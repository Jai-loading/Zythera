//! Deterministic fixture world: pins one reproducible set of simulator PKIs, policies,
//! enclave keys and quotes so tests, CLI fixture files and web samples agree bit-for-bit.

use crate::dataset::{sample_payroll_dataset, PayrollRow};
use crate::measurement::{
    default_approved_pcr1, default_deprecated_pcr1, default_good_pcrs, default_stale_kernel_pcrs,
    MeasurementLabels, PCR0_EIF, PCR3_IAM_ROLE,
};
use crate::nsm::SimNsm;
use crate::posture::PostureEmitter;
use attest::posture::PostureClaims;
use attest::util::hex_encode;
use attest::verify::{PosturePolicy, QuotePolicy};
use p384::elliptic_curve::Generate;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use std::collections::BTreeMap;

pub const FIXTURE_NOW_MS: u64 = 1_793_361_600_000; // 2026-10-30T12:00:00Z reference fixture clock
pub const FIXTURE_MODULE_ID: &str = "i-0f3a91c7d2e84b601";

pub struct FixtureWorld {
    pub nsm: SimNsm,
    pub posture: PostureEmitter,
    pub quote_policy: QuotePolicy,
    pub posture_policy: PosturePolicy,
    pub good_pcrs: BTreeMap<u32, Vec<u8>>,
    pub stale_pcrs: BTreeMap<u32, Vec<u8>>,
}

impl FixtureWorld {
    pub fn deterministic() -> Self {
        Self::with_seeds([101u8; 32], [202u8; 32])
    }

    pub fn with_seeds(nsm_seed: [u8; 32], posture_seed: [u8; 32]) -> Self {
        let nsm = SimNsm::new(nsm_seed, FIXTURE_MODULE_ID);
        let posture = PostureEmitter::new(posture_seed);
        let good_pcrs = default_good_pcrs();
        let stale_pcrs = default_stale_kernel_pcrs();
        let pcr0: [u8; 48] = good_pcrs[&PCR0_EIF].clone().try_into().unwrap();

        let mut quote_policy = QuotePolicy::from_pinned_root(
            &nsm.pki.root.cert_der,
            &pcr0,
            default_approved_pcr1(),
            default_deprecated_pcr1(),
        );
        quote_policy.expected_pcr2_hex =
            Some(hex_encode(good_pcrs[&crate::measurement::PCR2_APP].clone()));

        let posture_policy = PosturePolicy::from_pinned_root(
            &posture.pki.root.cert_der,
            vec![posture.issuer.clone()],
        );

        Self {
            nsm,
            posture,
            quote_policy,
            posture_policy,
            good_pcrs,
            stale_pcrs,
        }
    }

    pub fn pcr3(&self) -> Vec<u8> {
        self.good_pcrs[&PCR3_IAM_ROLE].clone()
    }

    pub fn pcr0(&self) -> [u8; 48] {
        self.good_pcrs[&PCR0_EIF].clone().try_into().unwrap()
    }

    pub fn enclave_secret_from_seed(seed: [u8; 32]) -> p384::SecretKey {
        let mut rng = ChaCha20Rng::from_seed(seed);
        p384::SecretKey::generate_from_rng(&mut rng)
    }

    pub fn default_enclave_secret() -> p384::SecretKey {
        Self::enclave_secret_from_seed([33u8; 32])
    }

    pub fn fresh_nonce(counter: u64) -> Vec<u8> {
        // 32-byte nonce derived deterministically from counter for reproducible fixtures
        attest::sha384_digest(format!("private-compute/fixture-nonce/{counter}").as_bytes())
            .to_vec()
    }

    pub fn make_quote(
        &self,
        enclave_secret: &p384::SecretKey,
        nonce: &[u8],
        timestamp_ms: u64,
        pcrs: &BTreeMap<u32, Vec<u8>>,
    ) -> Vec<u8> {
        self.nsm.issue_quote(
            pcrs,
            &enclave_secret.public_key().to_sec1_bytes(),
            nonce,
            timestamp_ms,
        )
    }

    pub fn make_posture_claims(&self, timestamp_ms: u64) -> PostureClaims {
        PostureClaims::clean(
            &self.nsm.module_id,
            FIXTURE_MODULE_ID,
            &self.pcr3(),
            timestamp_ms,
        )
    }

    pub fn make_posture_token(&self, claims: &PostureClaims) -> Vec<u8> {
        self.posture.emit(claims)
    }

    pub fn dataset_rows() -> Vec<PayrollRow> {
        sample_payroll_dataset()
    }
}

impl MeasurementLabels {
    pub fn modified_eif() -> Self {
        Self {
            eif_image: "enclave-payroll:evil-tampered-binary",
            ..crate::measurement::GOOD_LABELS
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use attest::verify::verify_quote;

    #[test]
    fn fixture_world_is_deterministic_and_quotes_verify() {
        let a = FixtureWorld::deterministic();
        let b = FixtureWorld::deterministic();
        assert_eq!(a.nsm.pki.root.cert_der, b.nsm.pki.root.cert_der);
        assert_eq!(a.posture.pki.root.cert_der, b.posture.pki.root.cert_der);

        let sk = FixtureWorld::default_enclave_secret();
        let nonce = FixtureWorld::fresh_nonce(1);
        let qa = a.make_quote(&sk, &nonce, FIXTURE_NOW_MS - 500, &a.good_pcrs);
        let qb = b.make_quote(&sk, &nonce, FIXTURE_NOW_MS - 500, &b.good_pcrs);
        assert_eq!(
            qa, qb,
            "same seed + same inputs must produce byte-identical COSE quote"
        );
        assert!(verify_quote(&qa, &nonce, &a.quote_policy, FIXTURE_NOW_MS).ok);

        // Modified EIF produces different PCR0 and fails pin
        let evil_pcrs = MeasurementLabels::modified_eif().to_pcrs();
        let qe = a.make_quote(&sk, &nonce, FIXTURE_NOW_MS - 500, &evil_pcrs);
        assert_eq!(
            verify_quote(&qe, &nonce, &a.quote_policy, FIXTURE_NOW_MS).failure_class,
            Some(attest::verify::QuoteFailureClass::MeasurementMismatch)
        );
    }
}
