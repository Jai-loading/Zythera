//! Simulated Nitro Security Module (NSM) issuing Nitro-shaped CBOR COSE_Sign1 quotes.

use crate::measurement::PCR_DIGEST_NAME;
use crate::pki::{generate_pki, PkiHierarchy};
use attest::cose::sign_cose_es384;
use attest::payload::encode_nitro_payload;
use attest::NitroPayload;
use std::collections::BTreeMap;

pub struct SimNsm {
    pub pki: PkiHierarchy,
    pub module_id: String,
}

impl SimNsm {
    pub fn new(seed: [u8; 32], module_id: &str) -> Self {
        let pki = generate_pki(
            seed,
            "sim-nsm",
            "Dev NSM Prototype Root CA",
            "Dev NSM Prototype Intermediate CA",
            &format!("NSM Module {module_id}"),
            "2026-01-01T00:00:00Z",
            "2036-01-01T00:00:00Z",
            true,
        );
        Self {
            pki,
            module_id: module_id.to_string(),
        }
    }

    pub fn with_pki(pki: PkiHierarchy, module_id: &str) -> Self {
        Self {
            pki,
            module_id: module_id.to_string(),
        }
    }

    pub fn build_payload(
        &self,
        pcrs: &BTreeMap<u32, Vec<u8>>,
        public_key: &[u8],
        nonce: &[u8],
        timestamp_ms: u64,
        user_data: Option<Vec<u8>>,
    ) -> NitroPayload {
        NitroPayload {
            module_id: self.module_id.clone(),
            timestamp_ms,
            digest: PCR_DIGEST_NAME.to_string(),
            pcrs: pcrs.clone(),
            certificate: self.pki.leaf.cert_der.clone(),
            cabundle: self.pki.cabundle(),
            public_key: public_key.to_vec(),
            user_data,
            nonce: Some(nonce.to_vec()),
        }
    }

    pub fn issue_quote(
        &self,
        pcrs: &BTreeMap<u32, Vec<u8>>,
        public_key: &[u8],
        nonce: &[u8],
        timestamp_ms: u64,
    ) -> Vec<u8> {
        self.issue_quote_with_user_data(pcrs, public_key, nonce, timestamp_ms, None)
    }

    pub fn issue_quote_with_user_data(
        &self,
        pcrs: &BTreeMap<u32, Vec<u8>>,
        public_key: &[u8],
        nonce: &[u8],
        timestamp_ms: u64,
        user_data: Option<Vec<u8>>,
    ) -> Vec<u8> {
        let payload = self.build_payload(pcrs, public_key, nonce, timestamp_ms, user_data);
        let cbor = encode_nitro_payload(&payload);
        sign_cose_es384(&self.pki.leaf.key, &cbor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::measurement::default_good_pcrs;
    use attest::cose::parse_cose_sign1;
    use attest::payload::decode_nitro_payload;

    #[test]
    fn pki_chain_names_and_flags_are_consistent() {
        let nsm = SimNsm::new([11u8; 32], "i-0123456789abcdef0");
        assert_eq!(nsm.pki.root.fingerprint_sha384_hex().len(), 96);
        // Deterministic across identical seed
        let nsm2 = SimNsm::new([11u8; 32], "i-0123456789abcdef0");
        assert_eq!(nsm.pki.root.cert_der, nsm2.pki.root.cert_der);
        assert_eq!(nsm.pki.leaf.cert_der, nsm2.pki.leaf.cert_der);
    }

    #[test]
    fn issued_quote_decodes_and_matches_fields() {
        let nsm = SimNsm::new([12u8; 32], "i-0a0b0c0d0e0f00001");
        let pcrs = default_good_pcrs();
        let pubkey = [3u8; 65];
        let nonce = b"0123456789abcdef";
        let cose_bytes = nsm.issue_quote(&pcrs, &pubkey, nonce, 1_792_857_600_000);
        let parsed = parse_cose_sign1(&cose_bytes).unwrap();
        let payload = decode_nitro_payload(&parsed.payload).unwrap();
        assert_eq!(payload.module_id, "i-0a0b0c0d0e0f00001");
        assert_eq!(payload.timestamp_ms, 1_792_857_600_000);
        assert_eq!(payload.digest, "SHA384");
        assert_eq!(payload.public_key, pubkey);
        assert_eq!(payload.nonce.as_deref(), Some(nonce.as_slice()));
        assert_eq!(payload.certificate, nsm.pki.leaf.cert_der);
        assert_eq!(payload.pcrs, pcrs);
        for i in 0u32..4 {
            assert_eq!(payload.pcr(i).unwrap().len(), 48);
        }
    }
}
