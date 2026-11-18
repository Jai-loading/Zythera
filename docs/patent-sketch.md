# Patent-Claim Sketch — Context-Aware Continuous Key Release

> **Important status note:** this is an engineering claim-drafting sketch written to clarify the
> invention's technical boundaries and prepare discussions with a qualified patent attorney.
> **It is not legal advice, not a filed patent, and not a guarantee of patentability.** Any actual
> filing requires a professional patentability / prior-art search, jurisdiction-specific review,
> inventorship confirmation, and consideration of thesis public-disclosure timing (public disclosure
> of a paper or repo before filing can destroy patent rights in many jurisdictions).

---

## Provisional title

**Method, system, and computer-readable storage medium for context-aware continuous attestation and
scope-bound key release on untrusted cloud infrastructure**

## Technical field

Confidential computing; trusted execution environments (TEEs); remote attestation (IETF RATS);
cryptographic key management; cloud security posture management (CSPM/CNAPP); access control.

## Background problem addressed

Conventional attestation-gated key management evaluates a hardware enclave quote — signatures,
certificate chains, and platform measurements — to decide whether to release a symmetric data key.
Such quotes establish code identity and a trusted computing base (TCB) state at a point in time, but
do not convey whether the surrounding host environment has since become exploitable (for example,
through network reachability, an unpatched exploitable vulnerability, and an over-privileged identity
forming a reachable attack path).

Combining an enclave quote with a cloud posture report in a naive boolean conjunction introduces three
technical defects:
1. **Evidence splicing:** a posture report from a separate, clean host can be paired with a valid quote
   from a compromised target host, since both artifacts verify under their respective issuers.
2. **All-or-nothing release:** binary release/deny policies must either release full plaintext access
   keys in moderately risky environments or refuse service altogether, with no cryptographically
   bound intermediate capability.
3. **Adversarial-signal contamination:** cloud posture rides the provider control plane. Where the
   provider itself is within the adversary model, trusting posture reports can *reduce* security
   relative to hardware-attestation-only gating.

## Summary of the claimed contribution (plain language)

A trust broker receives (a) a fresh hardware-rooted enclave quote certifying an enclave recipient
public key and platform measurements, and (b) a separately rooted, signed posture attestation token
describing environmental security conditions and asserting an environment identifier derived from
the enclave quote's module identifier and host-role measurement. The broker verifies both chains to
independently pinned roots, enforces cross-token equality of the environment binding (defeating
splicing), enforces hard cryptographic/measurement freshness gates, and — depending on a configured
threat-model regime — composes a context trust score and security-graph toxic-combination triggers
into one of several decisions, releasing key envelopes whose decryption context cryptographically
binds a permitted computation scope and expiry. Continuous re-attestation adjusts, down-scopes, or
revokes active sessions.

---

## Claims (drafting format)

### Independent Claim 1 (Method)

A computer-implemented method for controlling release of decryption key material to a trusted
execution environment operating on cloud infrastructure, the method executed by one or more
computing devices comprising a trust broker and a key management module, and comprising:

1. issuing a single-use cryptographic challenge `nonce` to an enclave instance associated with an
   enclave module identifier `module_id`;
2. receiving from the enclave instance a first evidence token comprising a COSE-signed attestation
   document whose signed payload includes a set of platform configuration register values `pcrs`, a
   timestamp `t_q`, the challenge `nonce`, a recipient public key `PK_enc` of an ephemeral asymmetric
   keypair generated inside the enclave, and a device certificate chain;
3. verifying, at the trust broker, (a) a signature of the COSE-signed attestation document under a
   public key certified by the device certificate chain, (b) a chain of certificates from the device
   certificate to a first root certificate whose cryptographic fingerprint is pinned in local trust
   policy and is not accepted from untrusted certificate bundles accompanying the first evidence
   token, and (c) freshness of `nonce` and `t_q` against `now`, including single-use tracking of
   consumed nonces;
4. comparing measurements from `pcrs` against local measurement policy comprising at least a pinned
   enclave image measurement corresponding to `PCR0` and a trusted computing base freshness set
   corresponding to a kernel or bootstrap measurement register, and classifying measurement
   non-conformance into at least a hard refusal class (unapproved or mismatched image/kernel) and a
   staleness class (known-deprecated trusted computing base);
5. receiving a second evidence token comprising a separately signed posture attestation issued by a
   posture signing key chaining to a second root certificate pinned in local trust policy independently
   of the first root certificate, the posture attestation encoding: environmental security claims
   including at least network exposure state, vulnerability indicators comprising a known-exploited
   indicator, and identity privilege state; a posture timestamp and validity window; and an asserted
   environment binding comprising the posture target module identifier `m_posture` and host identity
   measurement `r_posture` associated with a host identity platform configuration register;
6. verifying the second evidence token's signature and certificate chain to the pinned second root
   certificate and freshness of its timestamp and validity window, and **requiring as a hard
   fail-closed condition** that `m_posture` equals the attestation document's `module_id` and
   `r_posture` equals the host identity measurement value in `pcrs` (corresponding to `PCR3`), thereby
   preventing acceptance of a valid posture token originating from a different host or identity
   configuration;
7. selecting an appraisal branch based on a configured threat-model parameter:
   - when the threat-model parameter designates a posture-trusting regime, computing a composite
     context trust score from the environmental security claims and evaluating security-graph
     toxic-combination predicates over those claims; and
   - when the threat-model parameter designates a posture-distrusting (fully malicious provider)
     regime, excluding the environmental security claims and toxic-combination predicates from
     trust elevation and applying hardware-quote-only appraisal, while recording a fallback-mode
     indicator in the attestation result returned to the relying party;
8. determining a decision from a set of at least five outcomes — `release`, `release-scoped`,
   `defer`, `refuse`, and `revoke` — by applying non-overridable hard gates before context-score
   thresholds, wherein failure of signature, chain, pinned-root, nonce, timestamp, cross-token
   environment binding, or pinned-image measurement checks yields `refuse` (for initial requests)
   or `revoke` (for active sessions) irrespective of the composite context trust score;
9. upon determining `release` or `release-scoped`, constructing a key envelope comprising a
   data-encryption key and a permitted computation scope descriptor (`FullRaw` for `release`,
   `AggregateOnly` for `release-scoped`) together with an expiry timestamp, and wrapping the key
   envelope to `PK_enc` by deriving a wrapping key via key agreement between an ephemeral key-agreement
   private key of the key management module and `PK_enc` followed by key derivation in which context
   inputs cryptographically bind at least the permitted computation scope descriptor and expiry
   timestamp, and encrypting the key envelope under authenticated encryption using the derived
   wrapping key; and
10. performing periodic continuous re-attestation for active sessions established by released key
    envelopes and, upon post-release environmental degradation, either down-scoping an active session
    from `FullRaw` to `AggregateOnly` key release with shortened expiry or terminating the session
    (`revoke`) according to hysteresis rules distinguishing non-overridable security failures from
    transient score degradations.

### Dependent Claims

- **Claim 2 (cross-token PCR3 binding)** — The method of claim 1, wherein the host identity
  measurement `r_posture` in the posture attestation is checked for equality with `pcrs` at index 3
  (`PCR3`), such that rotating or substituting the parent host's IAM role invalidates previously
  issued posture attestations bound to a different role measurement.
- **Claim 3 (public-context KDF binding + AEAD-protected scope/expiry inside ciphertext)** — The method
  of claim 1, wherein the wrapping key is derived via HKDF-SHA384 using a salt comprising the single-use
  challenge `nonce` and a context `info` string encoding a domain-separation tag, a session identifier,
  and the recipient public key bytes; and the key envelope plaintext encodes the permitted scope
  descriptor, issue timestamp and expiry timestamp encrypted under AES-256-GCM with a job identifier as
  additional authenticated data, such that authenticated decryption (which verifies the authentication
  tag prior to releasing plaintext) fails upon any modification of scope or expiry ciphertext, and the
  enclave binds scope enforcement to the authenticated inner scope descriptor while ignoring unauthenticated
  outer scope labels.
- **Claim 4 (aggregate-only enforcement by pinned enclave code)** — The method of claim 3, wherein an
  enclave program whose `PCR0` measurement is pinned executes, upon unsealing an envelope with scope
  `AggregateOnly`, only deterministic aggregate transformations over decrypted records and suppresses
  emission of individual record fields, and upon unsealing an envelope with scope `FullRaw` permits
  emission of individual records as well as aggregates.
- **Claim 5 (three-leg toxic combination trigger)** — The method of claim 1, wherein a toxic
  combination predicate evaluates to true only when a conjunction of (i) internet-reachable network
  exposure, (ii) at least one vulnerability flagged with a known-exploited indicator, and (iii)
  an administrative or over-privileged identity state holds, and wherein determining `defer` rather
  than releasing key material occurs for initial requests while `revoke` occurs immediately for
  active sessions when the toxic combination predicate holds, overriding hysteresis grace periods.
- **Claim 6 (differential hysteresis revocation)** — The method of claim 1, wherein continuous
  re-attestation revokes an active session immediately upon a measurement, signature, nonce, or
  cross-token binding failure, and revokes upon a soft trust-score degradation only after the soft
  degradation persists for a configurable number `k` of consecutive re-attestation intervals,
  reducing revocation flapping caused by transient control-plane scan variance.
- **Claim 7 (explicitly signaled degraded assurance mode)** — The method of claim 1, wherein in the
  posture-distrusting regime an attestation result record emitted alongside key release encodes a
  machine-readable field identifying quote-only fallback, such that a downstream auditor verifying
  the result bundle offline distinguishes full context-aware assurance from quote-only assurance.
- **Claim 8 (asymmetric freshness windows for two evidence types)** — The method of claim 1, wherein
  a maximum permissible age `max_quote_age_ms` of the first evidence token and a maximum permissible
  age `max_posture_age_ms` of the second evidence token are independently configured and differ,
  reflecting different refresh cadences of hardware quote generation and control-plane posture
  scanning, and wherein staleness of posture in the posture-trusting regime yields `defer` for initial
  requests rather than `release`.
- **Claim 9 (offline third-party result bundle verification)** — The method of claim 1, further
  comprising emitting to a third-party verifier an attestation bundle comprising the COSE-signed
  attestation document, certificate chain, decision metadata including scope and fallback indicator,
  computation result bytes, result timestamp, job identifier, and an ECDSA signature over a digest of
  said fields generated by the enclave's ephemeral private key corresponding to `PK_enc`, and enabling
  the third-party verifier to verify the bundle without communicating with the cloud compute host.
- **Claim 10 (non-CA leaf and CA-chain key-usage enforcement)** — The method of claim 1, wherein
  chain verification enforces that the leaf certificate in the attestation document is not a
  certificate authority (`BasicConstraints.ca == false`), intermediate certificates assert
  `BasicConstraints.ca == true` and certificate-signing key usage where `KeyUsage` is present, and
  signature algorithms on certificates match an approved ECDSA-with-SHA-384 identifier.

### Independent System & CRM Claims

- **Claim 11 (System)** — A confidential compute key-release system comprising one or more hardware
  processors and memory storing instructions that, when executed, cause the system to perform the
  method of any one of claims 1–10, the system comprising: a stateless evidence verification module
  configured to run natively or compiled to WebAssembly in a relying-party browser; a stateful trust
  broker maintaining a single-use nonce store and an active session table; a sealed key wrapping
  module; and an offline verification interface executable by an unaffiliated third party.
- **Claim 12 (Non-transitory computer-readable medium)** — A non-transitory computer-readable storage
  medium storing instructions which, when executed by one or more processors, cause the one or more
  processors to perform the method of any one of claims 1–10.

---

## Prior-art differentiation & fallback positions for prosecution

| Anticipated examiner citation | Overlap | Distinguishing feature we argue |
|---|---|---|
| AWS KMS recipient attestation (`kms:RecipientAttestation:PCR*`) | Quote → key release on PCR pins | No separate-rooted, cross-bound posture token; no `AggregateOnly` scope envelope; no provider-threat-model fallback |
| CNCF Trustee KBS / Veraison EAR composite policy | Policy-gated key broker on attestation tokens | Our input includes a non-TEE control-plane posture token bound by `module_id` + `PCR3`, cross-checked against TEE quote; not a standard EAR submodule |
| CPU+GPU composite evidence binding prior art | Binding two evidence tokens to one environment | Binds a *hardware* quote to an *untrusted control-plane CSPM* signal whose trust weight is conditional on threat-model regime; plus scope-bound key envelopes |
| Keylime / continuous RA remediation | Periodic re-check & remediate | Remediation is key down-scoping/revocation with dual trigger classes (toxic combination immediate vs score hysteresis) |
| Wiz Security Graph toxic combinations | Graph correlation of exposure+vuln+IAM | Output is consumed cryptographically inside key-release envelope generation rather than only raising human alerts |

## Open legal / strategy questions to settle before any filing

1. **Public disclosure timing:** publishing code or a paper before filing can bar foreign patent
   rights and start the US grace-period clock. Decide patent-first vs open-source-paper-first early.
2. **Jurisdictions & cost:** utility patent prosecution is expensive; is this realistic for a degree
   project, or is a published defensive disclosure + academic paper the better primary outcome?
3. **Inventorship & institutional IP policy:** university IP ownership rules often assign inventions
   made as part of a degree project to the institution — check regulations before filing personally.
4. **Attorney review of claim breadth:** claims 1–12 should be reviewed for 35 U.S.C. §101 (abstract
   idea) eligibility framing around specific technical improvements to cryptographic key management
   and cross-domain data integrity, not abstract risk scoring in the abstract.
