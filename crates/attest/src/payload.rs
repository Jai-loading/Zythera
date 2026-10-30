//! CBOR codec for the Nitro-shaped attestation payload (`docs/low-level.md` Step 3).

use crate::error::AttestError;
use crate::types::NitroPayload;
use minicbor::{Decoder, Encoder};
use std::collections::BTreeMap;

pub const DIGEST_ALGORITHM: &str = "SHA384";

pub fn encode_nitro_payload(p: &NitroPayload) -> Vec<u8> {
    let mut field_count = 7u64;
    if p.user_data.is_some() {
        field_count += 1;
    }
    if p.nonce.is_some() {
        field_count += 1;
    }
    let mut out = Vec::with_capacity(512);
    let mut e = Encoder::new(&mut out);
    e.map(field_count).expect("infallible");

    e.str("module_id")
        .expect("infallible")
        .str(&p.module_id)
        .expect("infallible");
    e.str("timestamp")
        .expect("infallible")
        .u64(p.timestamp_ms)
        .expect("infallible");
    e.str("digest")
        .expect("infallible")
        .str(&p.digest)
        .expect("infallible");

    e.str("pcrs")
        .expect("infallible")
        .map(p.pcrs.len() as u64)
        .expect("infallible");
    for (idx, val) in &p.pcrs {
        e.u32(*idx)
            .expect("infallible")
            .bytes(val)
            .expect("infallible");
    }

    e.str("certificate")
        .expect("infallible")
        .bytes(&p.certificate)
        .expect("infallible");

    e.str("cabundle")
        .expect("infallible")
        .array(p.cabundle.len() as u64)
        .expect("infallible");
    for cert in &p.cabundle {
        e.bytes(cert).expect("infallible");
    }

    e.str("public_key")
        .expect("infallible")
        .bytes(&p.public_key)
        .expect("infallible");

    if let Some(ud) = &p.user_data {
        e.str("user_data")
            .expect("infallible")
            .bytes(ud)
            .expect("infallible");
    }
    if let Some(n) = &p.nonce {
        e.str("nonce")
            .expect("infallible")
            .bytes(n)
            .expect("infallible");
    }
    out
}

pub fn decode_nitro_payload(bytes: &[u8]) -> Result<NitroPayload, AttestError> {
    let mut d = Decoder::new(bytes);
    let len = d.map()?.ok_or(AttestError::CoseStructure(
        "Nitro payload must be a CBOR map",
    ))?;

    let mut module_id = None;
    let mut timestamp_ms = None;
    let mut digest = None;
    let mut pcrs: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    let mut pcrs_seen = false;
    let mut certificate = None;
    let mut cabundle = Vec::new();
    let mut public_key = None;
    let mut user_data = None;
    let mut nonce = None;

    for _ in 0..len {
        let key = d.str()?;
        match key {
            "module_id" => module_id = Some(d.str()?.to_string()),
            "timestamp" => timestamp_ms = Some(d.u64()?),
            "digest" => digest = Some(d.str()?.to_string()),
            "pcrs" => {
                let plen = d
                    .map()?
                    .ok_or(AttestError::CoseStructure("pcrs must be a map"))?;
                for _ in 0..plen {
                    let idx = d.u32()?;
                    let val = d.bytes()?.to_vec();
                    pcrs.insert(idx, val);
                }
                pcrs_seen = true;
            }
            "certificate" => certificate = Some(d.bytes()?.to_vec()),
            "cabundle" => {
                let clen = d
                    .array()?
                    .ok_or(AttestError::CoseStructure("cabundle must be an array"))?;
                for _ in 0..clen {
                    cabundle.push(d.bytes()?.to_vec());
                }
            }
            "public_key" => public_key = Some(d.bytes()?.to_vec()),
            "user_data" => {
                if d.datatype()? == minicbor::data::Type::Null {
                    d.null()?;
                    user_data = None;
                } else {
                    user_data = Some(d.bytes()?.to_vec());
                }
            }
            "nonce" => {
                if d.datatype()? == minicbor::data::Type::Null {
                    d.null()?;
                    nonce = None;
                } else {
                    nonce = Some(d.bytes()?.to_vec());
                }
            }
            _ => {
                d.skip()?;
            }
        }
    }

    if d.position() != bytes.len() {
        return Err(AttestError::CoseStructure(
            "trailing bytes after Nitro payload map",
        ));
    }

    Ok(NitroPayload {
        module_id: module_id.ok_or(AttestError::CoseStructure("missing module_id"))?,
        timestamp_ms: timestamp_ms.ok_or(AttestError::CoseStructure("missing timestamp"))?,
        digest: digest.ok_or(AttestError::CoseStructure("missing digest"))?,
        pcrs: if pcrs_seen {
            pcrs
        } else {
            return Err(AttestError::CoseStructure("missing pcrs"));
        },
        certificate: certificate.ok_or(AttestError::CoseStructure("missing certificate"))?,
        cabundle,
        public_key: public_key.ok_or(AttestError::CoseStructure("missing public_key"))?,
        user_data,
        nonce,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_roundtrip_and_trailing_bytes_rejected() {
        let mut pcrs = BTreeMap::new();
        pcrs.insert(0, vec![1u8; 48]);
        pcrs.insert(3, vec![2u8; 48]);
        let p = NitroPayload {
            module_id: "i-abc".to_string(),
            timestamp_ms: 1_792_857_600_000,
            digest: "SHA384".to_string(),
            pcrs,
            certificate: vec![0x30, 0x03],
            cabundle: vec![vec![1, 2, 3]],
            public_key: vec![4u8; 65],
            user_data: Some(vec![9, 9]),
            nonce: Some(vec![7u8; 16]),
        };
        let enc = encode_nitro_payload(&p);
        let dec = decode_nitro_payload(&enc).unwrap();
        assert_eq!(dec, p);

        let mut trailing = enc.clone();
        trailing.extend_from_slice(&[0x63, 0x62, 0x61, 0x64]); // 'bad'
        assert!(decode_nitro_payload(&trailing).is_err());
    }
}
