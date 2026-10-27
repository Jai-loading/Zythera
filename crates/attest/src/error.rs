use thiserror::Error;

#[derive(Debug, Error)]
pub enum AttestError {
    #[error("CBOR decode error: {0}")]
    Cbor(String),

    #[error("invalid COSE_Sign1 structure: {0}")]
    CoseStructure(&'static str),

    #[error("unsupported COSE algorithm {0} (expected -35 / ES384)")]
    UnsupportedAlgorithm(i64),

    #[error("X.509 parse error: {0}")]
    X509(String),

    #[error("certificate chain error: {0}")]
    Chain(String),

    #[error("root certificate fingerprint does not match pinned root")]
    UntrustedRoot,

    #[error("signature verification failed")]
    InvalidSignature,

    #[error("unsupported or malformed public key: {0}")]
    UnsupportedKey(&'static str),

    #[error("nonce length {got} below required minimum {required}")]
    NonceLength { got: usize, required: usize },

    #[error("nonce mismatch")]
    NonceMismatch,

    #[error("nonce was already consumed (replay detected)")]
    NonceReplay,

    #[error("measurement mismatch on {0}")]
    MeasurementMismatch(&'static str),

    #[error("stale TCB (kernel measurement is in deprecated set)")]
    StaleTcb,

    #[error("unapproved kernel measurement (not in approved TCB set)")]
    UnapprovedKernel,

    #[error("posture issuer '{0}' is not in allowlist")]
    PostureIssuer(String),

    #[error("cross-domain binding mismatch on {0}")]
    BindingMismatch(&'static str),

    #[error("result signature verification failed")]
    ResultSignatureInvalid,

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("invalid parameter: {0}")]
    InvalidParam(String),
}

impl From<minicbor::decode::Error> for AttestError {
    fn from(e: minicbor::decode::Error) -> Self {
        AttestError::Cbor(e.to_string())
    }
}
