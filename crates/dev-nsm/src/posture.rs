//! Synthetic posture emitter with its own independent Root CA -> Intermediate -> Signer chain.

use crate::pki::{generate_pki, PkiHierarchy};
use attest::cose::sign_cose_es384;
use attest::posture::{encode_posture_payload, PostureClaims, SignedPosturePayload};

pub struct PostureEmitter {
    pub pki: PkiHierarchy,
    pub issuer: String,
}

impl PostureEmitter {
    pub fn new(seed: [u8; 32]) -> Self {
        let pki = generate_pki(
            seed,
            "sim-posture-emitter",
            "Dev Posture Prototype Root CA",
            "Dev Posture Intermediate CA",
            "Posture Scanner Signer 01",
            "2026-01-01T00:00:00Z",
            "2036-01-01T00:00:00Z",
            true,
        );
        Self {
            pki,
            issuer: attest::posture::DEFAULT_POSTURE_ISSUER.to_string(),
        }
    }

    pub fn emit(&self, claims: &PostureClaims) -> Vec<u8> {
        let payload = SignedPosturePayload {
            claims: claims.clone(),
            certificate: self.pki.leaf.cert_der.clone(),
            cabundle: self.pki.cabundle(),
        };
        let cbor = encode_posture_payload(&payload);
        sign_cose_es384(&self.pki.leaf.key, &cbor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use attest::cose::parse_cose_sign1;
    use attest::posture::decode_posture_payload;

    #[test]
    fn posture_emitter_has_distinct_root_and_valid_signature_bytes() {
        let emitter = PostureEmitter::new([44u8; 32]);
        let nsm = crate::nsm::SimNsm::new([11u8; 32], "m-test");
        assert_ne!(emitter.pki.root.cert_der, nsm.pki.root.cert_der);
        let claims = PostureClaims::toxic_combo("m-test", "i-test", &[9u8; 48], 1_792_857_600_000);
        let token = emitter.emit(&claims);
        let cose = parse_cose_sign1(&token).unwrap();
        let dec = decode_posture_payload(&cose.payload).unwrap();
        assert_eq!(dec.claims, claims);
        assert_eq!(dec.certificate, emitter.pki.leaf.cert_der);
    }
}
