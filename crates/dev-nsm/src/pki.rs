//! Deterministic simulator X.509 PKI hierarchies (Root CA -> Intermediate CA -> Leaf cert).
//!
//! Roots generated here are prototype-only trust anchors and must be pinned by fingerprint
//! in verifier configuration, never implicitly trusted because they appear in a cabundle.

use attest::sha384_digest;
use der::{Decode, Encode};
use p384::{ecdsa::SigningKey, elliptic_curve::Generate};
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, SeedableRng};

pub fn new_signing_key(rng: &mut (impl CryptoRng + ?Sized)) -> SigningKey {
    SigningKey::generate_from_rng(rng)
}
use std::str::FromStr;
use x509_cert::{
    builder::{profile::BuilderProfile, Builder, CertificateBuilder},
    certificate::TbsCertificate,
    ext::{
        pkix::{BasicConstraints, KeyUsage, KeyUsages, SubjectKeyIdentifier},
        Extensions, ToExtension,
    },
    name::Name,
    serial_number::SerialNumber,
    spki::{SubjectPublicKeyInfo, SubjectPublicKeyInfoRef},
    time::{Time, Validity},
};

pub struct DevProfile {
    pub subject: Name,
    pub issuer: Name,
    pub is_ca: bool,
    pub path_len: Option<u8>,
    pub key_cert_sign: bool,
}

impl BuilderProfile for DevProfile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.issuer.clone()
    }
    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<x509_cert::ext::Extension>> {
        let mut out = Vec::new();
        let empty = Extensions::new();
        let bc = BasicConstraints {
            ca: self.is_ca,
            path_len_constraint: self.path_len,
        };
        out.push(
            bc.to_extension(tbs.subject(), &empty)
                .expect("basic constraints encoding"),
        );
        let ski = SubjectKeyIdentifier::try_from(spk).expect("subject key identifier");
        out.push(
            ski.to_extension(tbs.subject(), &empty)
                .expect("ski encoding"),
        );
        let flags: der::flagset::FlagSet<KeyUsages> = if self.key_cert_sign {
            KeyUsages::KeyCertSign | KeyUsages::CRLSign | KeyUsages::DigitalSignature
        } else {
            KeyUsages::DigitalSignature.into()
        };
        let ku = KeyUsage(flags);
        out.push(
            ku.to_extension(tbs.subject(), &empty)
                .expect("key usage encoding"),
        );
        Ok(out)
    }
}

#[derive(Clone)]
pub struct KeyCert {
    pub key: SigningKey,
    pub cert_der: Vec<u8>,
}

impl KeyCert {
    pub fn verifying_key(&self) -> p384::ecdsa::VerifyingKey {
        *self.key.verifying_key()
    }

    pub fn fingerprint_sha384_hex(&self) -> String {
        attest::hex_encode(sha384_digest(&self.cert_der))
    }

    pub fn pubkey_sec1(&self) -> Vec<u8> {
        self.key
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec()
    }
}

pub struct PkiHierarchy {
    pub label: String,
    pub root: KeyCert,
    pub intermediate: KeyCert,
    pub leaf: KeyCert,
}

fn build_signed_cert(
    profile: DevProfile,
    serial: u64,
    validity: &Validity,
    subject_key: &SigningKey,
    issuer_key: &SigningKey,
) -> Vec<u8> {
    let spki =
        SubjectPublicKeyInfo::from_key(subject_key.verifying_key()).expect("SPKI from P-384 key");
    let builder = CertificateBuilder::new(profile, SerialNumber::from(serial), *validity, spki)
        .expect("valid certificate builder");
    let cert = builder
        .build::<_, p384::ecdsa::DerSignature>(issuer_key)
        .expect("certificate signing");
    cert.to_der().expect("certificate DER")
}

fn serial_from_seed(seed: [u8; 32], salt: u8) -> u64 {
    let mut h = [0u8; 48];
    h.copy_from_slice(&sha384_digest(&[seed.as_slice(), &[salt]].concat()));
    u64::from_be_bytes(h[..8].try_into().unwrap()) | 1
}

#[allow(clippy::too_many_arguments)]
pub fn generate_pki(
    seed: [u8; 32],
    label: &str,
    root_cn: &str,
    intermediate_cn: &str,
    leaf_cn: &str,
    not_before: &str,
    not_after: &str,
    intermediate_key_cert_sign: bool,
) -> PkiHierarchy {
    let mut rng = ChaCha20Rng::from_seed(seed);
    let root_sk = new_signing_key(&mut rng);
    let int_sk = new_signing_key(&mut rng);
    let leaf_sk = new_signing_key(&mut rng);

    let validity = Validity::new(
        Time::from_str(not_before).expect("valid not_before ISO time"),
        Time::from_str(not_after).expect("valid not_after ISO time"),
    );

    let root_name =
        Name::from_str(&format!("CN={root_cn},O=PrivateCompute Prototype PKI")).unwrap();
    let int_name = Name::from_str(&format!(
        "CN={intermediate_cn},O=PrivateCompute Prototype PKI"
    ))
    .unwrap();
    let leaf_name =
        Name::from_str(&format!("CN={leaf_cn},O=PrivateCompute Prototype PKI")).unwrap();

    let root_der = build_signed_cert(
        DevProfile {
            subject: root_name.clone(),
            issuer: root_name.clone(),
            is_ca: true,
            path_len: Some(2),
            key_cert_sign: true,
        },
        serial_from_seed(seed, 1),
        &validity,
        &root_sk,
        &root_sk,
    );

    let int_der = build_signed_cert(
        DevProfile {
            subject: int_name.clone(),
            issuer: root_name.clone(),
            is_ca: true,
            path_len: Some(1),
            key_cert_sign: intermediate_key_cert_sign,
        },
        serial_from_seed(seed, 2),
        &validity,
        &int_sk,
        &root_sk,
    );

    let leaf_der = build_signed_cert(
        DevProfile {
            subject: leaf_name,
            issuer: int_name,
            is_ca: false,
            path_len: None,
            key_cert_sign: false,
        },
        serial_from_seed(seed, 3),
        &validity,
        &leaf_sk,
        &int_sk,
    );

    PkiHierarchy {
        label: label.to_string(),
        root: KeyCert {
            key: root_sk,
            cert_der: root_der,
        },
        intermediate: KeyCert {
            key: int_sk,
            cert_der: int_der,
        },
        leaf: KeyCert {
            key: leaf_sk,
            cert_der: leaf_der,
        },
    }
}

/// Issue an additional leaf certificate under this hierarchy's intermediate CA with custom
/// validity bounds (used to isolate expired / not-yet-valid leaf tests without changing root pin).
pub fn issue_extra_leaf(
    pki: &PkiHierarchy,
    seed: [u8; 32],
    leaf_cn: &str,
    not_before: &str,
    not_after: &str,
) -> KeyCert {
    let mut rng = ChaCha20Rng::from_seed(seed);
    let sk = new_signing_key(&mut rng);
    let validity = Validity::new(
        Time::from_str(not_before).expect("valid ISO not_before"),
        Time::from_str(not_after).expect("valid ISO not_after"),
    );
    let subject_name =
        Name::from_str(&format!("CN={leaf_cn},O=PrivateCompute Prototype PKI")).unwrap();
    // Recover issuer Name string from intermediate cert DER via x509-cert decoding
    let int_cert = x509_cert::Certificate::from_der(&pki.intermediate.cert_der)
        .expect("parse intermediate DER");
    let issuer_name = int_cert.tbs_certificate().subject().clone();
    let profile = DevProfile {
        subject: subject_name,
        issuer: issuer_name,
        is_ca: false,
        path_len: None,
        key_cert_sign: false,
    };
    let cert_der = build_signed_cert(
        profile,
        serial_from_seed(seed, 77),
        &validity,
        &sk,
        &pki.intermediate.key,
    );
    KeyCert { key: sk, cert_der }
}
impl PkiHierarchy {
    pub fn cabundle(&self) -> Vec<Vec<u8>> {
        vec![
            self.intermediate.cert_der.clone(),
            self.root.cert_der.clone(),
        ]
    }

    pub fn root_sha384_bytes(&self) -> [u8; 48] {
        sha384_digest(&self.root.cert_der)
    }

    pub fn root_fingerprint_hex(&self) -> String {
        self.root.fingerprint_sha384_hex()
    }
}
