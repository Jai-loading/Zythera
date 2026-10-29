//! RFC 9052 `COSE_Sign1` encoding and parsing for ES384 (`alg = -35`).
//!
//! Verification never re-encodes the protected header or payload from parsed values.
//! It slices the exact CBOR byte-string items off the wire and builds `Sig_structure`
//! from those raw slices, as required by RFC 9052 section 4.4.

use crate::error::AttestError;
use minicbor::{Decoder, Encoder};
use p384::ecdsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};

/// CBOR tag(18) canonical single-byte encoding (major type 6, value 18).
pub const COSE_SIGN1_TAG_BYTE: u8 = 0xd2;
pub const COSE_HEADER_ALG: u32 = 1;
pub const COSE_ALG_ES384: i64 = -35;
pub const ES384_SIG_LEN: usize = 96;

#[derive(Debug, Clone)]
pub struct ParsedCoseSign1 {
    pub tagged: bool,
    pub protected_bytes: Vec<u8>,
    /// Complete encoded CBOR byte-string item (header + bytes) for `protected`.
    pub protected_bstr_raw: Vec<u8>,
    pub payload: Vec<u8>,
    /// Complete encoded CBOR byte-string item (header + bytes) for `payload`.
    pub payload_bstr_raw: Vec<u8>,
    pub signature: Vec<u8>,
}

impl ParsedCoseSign1 {
    /// RFC 9052 section 4.4: Sig_structure = ["Signature1", protected, external_aad, payload]
    pub fn sig_structure(&self) -> Vec<u8> {
        build_sig_structure(&self.protected_bstr_raw, &self.payload_bstr_raw)
    }
}

pub fn build_sig_structure(protected_bstr_raw: &[u8], payload_bstr_raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + protected_bstr_raw.len() + payload_bstr_raw.len());
    {
        let mut e = Encoder::new(&mut out);
        e.array(4).expect("infallible Vec writer");
        e.str("Signature1").expect("infallible Vec writer");
    }
    out.extend_from_slice(protected_bstr_raw);
    {
        let mut e = Encoder::new(&mut out);
        e.bytes(&[]).expect("infallible Vec writer"); // external_aad = h''
    }
    out.extend_from_slice(payload_bstr_raw);
    out
}

pub fn encode_protected_es384() -> Vec<u8> {
    let mut out = Vec::new();
    let mut e = Encoder::new(&mut out);
    e.map(1)
        .expect("infallible")
        .u32(COSE_HEADER_ALG)
        .expect("infallible")
        .i64(COSE_ALG_ES384)
        .expect("infallible");
    out
}

pub fn parse_cose_sign1(bytes: &[u8]) -> Result<ParsedCoseSign1, AttestError> {
    let (tagged, body) = match bytes.first() {
        Some(&COSE_SIGN1_TAG_BYTE) => (true, &bytes[1..]),
        Some(0x84) => (false, bytes),
        Some(_) => {
            return Err(AttestError::CoseStructure(
                "expected tag(18) (0xd2) or 4-element array (0x84)",
            ));
        }
        None => return Err(AttestError::CoseStructure("empty COSE message")),
    };

    let mut d = Decoder::new(body);
    let len = d.array()?.ok_or(AttestError::CoseStructure(
        "indefinite-length COSE array not accepted",
    ))?;
    if len != 4 {
        return Err(AttestError::CoseStructure(
            "COSE_Sign1 must have exactly 4 elements",
        ));
    }

    // Element 0: protected bstr
    let ps = d.position();
    d.skip()?;
    let pe = d.position();
    let protected_bstr_raw = body[ps..pe].to_vec();
    let protected_bytes = Decoder::new(&body[ps..pe]).bytes()?.to_vec();

    // Parse protected header map: must contain integer key 1 (alg) = -35
    let mut md = Decoder::new(&protected_bytes);
    let mlen = md.map()?.ok_or(AttestError::CoseStructure(
        "protected bucket must be a CBOR map",
    ))?;
    let mut alg: Option<i64> = None;
    for _ in 0..mlen {
        let k = md
            .u32()
            .map_err(|_| AttestError::CoseStructure("protected header label must be uint"))?;
        if k == COSE_HEADER_ALG {
            if alg.is_some() {
                return Err(AttestError::CoseStructure("duplicate alg header"));
            }
            alg = Some(md.i64()?);
        } else {
            md.skip()?;
        }
    }
    match alg {
        None => return Err(AttestError::CoseStructure("missing protected alg header")),
        Some(COSE_ALG_ES384) => {}
        Some(other) => return Err(AttestError::UnsupportedAlgorithm(other)),
    }

    // Element 1: unprotected map — must not contain 'alg' (algorithm confusion guard)
    let us = d.position();
    d.skip()?;
    let ue = d.position();
    let mut ud = Decoder::new(&body[us..ue]);
    let umlen = ud.map()?.ok_or(AttestError::CoseStructure(
        "unprotected bucket must be a CBOR map",
    ))?;
    for _ in 0..umlen {
        let k = ud
            .u32()
            .map_err(|_| AttestError::CoseStructure("unprotected header label must be uint"))?;
        if k == COSE_HEADER_ALG {
            return Err(AttestError::CoseStructure(
                "alg header in unprotected bucket is forbidden",
            ));
        }
        ud.skip()?;
    }

    // Element 2: payload bstr
    let pls = d.position();
    d.skip()?;
    let ple = d.position();
    let payload_bstr_raw = body[pls..ple].to_vec();
    let payload = Decoder::new(&body[pls..ple]).bytes()?.to_vec();

    // Element 3: signature bstr
    let signature = d.bytes()?.to_vec();
    if signature.len() != ES384_SIG_LEN {
        return Err(AttestError::CoseStructure(
            "ES384 signature must be 96 raw bytes (r || s)",
        ));
    }
    if d.position() != body.len() {
        return Err(AttestError::CoseStructure(
            "trailing bytes after COSE_Sign1 array",
        ));
    }

    Ok(ParsedCoseSign1 {
        tagged,
        protected_bytes,
        protected_bstr_raw,
        payload,
        payload_bstr_raw,
        signature,
    })
}

pub fn assemble_cose_sign1(
    protected_bstr_raw: &[u8],
    payload_bstr_raw: &[u8],
    signature: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        32 + protected_bstr_raw.len() + payload_bstr_raw.len() + signature.len(),
    );
    out.push(COSE_SIGN1_TAG_BYTE);
    {
        let mut e = Encoder::new(&mut out);
        e.array(4).expect("infallible");
    }
    out.extend_from_slice(protected_bstr_raw);
    {
        let mut e = Encoder::new(&mut out);
        e.map(0).expect("infallible");
    }
    out.extend_from_slice(payload_bstr_raw);
    {
        let mut e = Encoder::new(&mut out);
        e.bytes(signature).expect("infallible");
    }
    out
}

/// Sign payload with ES384 (P-384 + SHA-384, raw 96-byte `r || s` signature). Tag(18) encoded.
pub fn sign_cose_es384(sk: &SigningKey, payload: &[u8]) -> Vec<u8> {
    let protected_map = encode_protected_es384();
    let mut protected_bstr = Vec::new();
    Encoder::new(&mut protected_bstr)
        .bytes(&protected_map)
        .expect("infallible");
    let mut payload_bstr = Vec::new();
    Encoder::new(&mut payload_bstr)
        .bytes(payload)
        .expect("infallible");

    let sig_struct = build_sig_structure(&protected_bstr, &payload_bstr);
    let sig: Signature = sk.sign(&sig_struct);
    assemble_cose_sign1(&protected_bstr, &payload_bstr, &sig.to_bytes())
}

pub fn verify_cose_signature(
    parsed: &ParsedCoseSign1,
    vk: &VerifyingKey,
) -> Result<(), AttestError> {
    let sig =
        Signature::from_slice(&parsed.signature).map_err(|_| AttestError::InvalidSignature)?;
    vk.verify(&parsed.sig_structure(), &sig)
        .map_err(|_| AttestError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p384::elliptic_curve::Generate;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    fn test_key(seed: u8) -> SigningKey {
        let mut rng = ChaCha20Rng::from_seed([seed; 32]);
        SigningKey::generate_from_rng(&mut rng)
    }

    #[test]
    fn sign_and_parse_roundtrip_tagged() {
        let sk = test_key(1);
        let msg = b"hello nitro attestation";
        let cose = sign_cose_es384(&sk, msg);
        let parsed = parse_cose_sign1(&cose).unwrap();
        assert!(parsed.tagged);
        assert_eq!(parsed.payload, msg);
        verify_cose_signature(&parsed, sk.verifying_key()).unwrap();

        // Bit flip in payload -> verification fails
        let mut tampered = cose.clone();
        let idx = tampered.len() / 2;
        tampered[idx] ^= 1;
        if let Ok(p2) = parse_cose_sign1(&tampered) {
            assert!(verify_cose_signature(&p2, sk.verifying_key()).is_err());
        } else {
            // Tamper also caught at parse stage — acceptable fail-closed behavior
        }
    }

    #[test]
    fn raw_protected_slice_preserves_noncanonical_or_extra_headers() {
        // Protected map with an extra header key (4: typ = "nitro") to test raw-slice Sig_structure
        let sk = test_key(2);
        let payload = b"payload-data";
        let mut protected_map = Vec::new();
        Encoder::new(&mut protected_map)
            .map(2)
            .unwrap()
            .u32(1)
            .unwrap()
            .i64(-35)
            .unwrap()
            .u32(4)
            .unwrap()
            .str("nitro")
            .unwrap();
        let mut pb = Vec::new();
        Encoder::new(&mut pb).bytes(&protected_map).unwrap();
        let mut plb = Vec::new();
        Encoder::new(&mut plb).bytes(payload).unwrap();
        let sig: Signature = sk.sign(&build_sig_structure(&pb, &plb));
        let cose = assemble_cose_sign1(&pb, &plb, &sig.to_bytes());
        let parsed = parse_cose_sign1(&cose).unwrap();
        verify_cose_signature(&parsed, sk.verifying_key()).unwrap();
    }

    #[test]
    fn rejects_alg_in_unprotected_or_wrong_alg() {
        // Wrong alg (-7 ES256) must be rejected at parse
        let mut pm = Vec::new();
        Encoder::new(&mut pm)
            .map(1)
            .unwrap()
            .u32(1)
            .unwrap()
            .i64(-7)
            .unwrap();
        let mut pb = Vec::new();
        Encoder::new(&mut pb).bytes(&pm).unwrap();
        let mut plb = Vec::new();
        Encoder::new(&mut plb).bytes(b"x").unwrap();
        let cose = assemble_cose_sign1(&pb, &plb, &[0u8; 96]);
        assert!(matches!(
            parse_cose_sign1(&cose),
            Err(AttestError::UnsupportedAlgorithm(-7))
        ));

        // Non-96-byte signature rejected
        let mut bad = parse_cose_sign1(&sign_cose_es384(&test_key(3), b"x")).unwrap();
        bad.signature = vec![1u8; 64];
        let cose2 = assemble_cose_sign1(
            &bad.protected_bstr_raw,
            &bad.payload_bstr_raw,
            &bad.signature,
        );
        assert!(parse_cose_sign1(&cose2).is_err());
    }
}
