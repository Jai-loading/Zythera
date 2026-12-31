# Project Proposal & Scope — Context-Aware Continuous Attestation

> **Status:** scoped proposal (v0, Thread A). Supersedes the open-ended milestone list in
> `original-chipoath-design-spec.md` where the two conflict.
> Related reading: `docs/threat-model.md` (adversary model), `docs/low-level.md` (protocol),
> `docs/preexisting-tech.md` (prior art positioning).

---

## 1. Problem statement

Confidential computing protects **data in use** inside a hardware Trusted Execution Environment
(TEE). Platforms such as AWS Nitro Enclaves emit a signed **attestation document** proving that a
specific image (`PCR0`) booted on genuine platform hardware with a specific kernel/bootstrap
measurement. An attestation-gated KMS (AWS KMS recipient attestation, or an external Key Broker
Service such as Confidential Containers Trustee) releases a decryption key only if that quote
matches policy.

That baseline leaves three concrete gaps on infrastructure the data owner does not control:

1. **Point-in-time blindness.** A valid quote says *which code started*, not whether the
   surrounding host VM, security group, IAM role, or patch state later became exploitable.
2. **Environmental context is disconnected from key release.** Cloud posture tools (CSPM / CNAPP,
   exemplified by Wiz) rank environmental exploitability — internet exposure, known-exploited
   vulnerabilities, over-privileged identities, toxic combinations — but have no role in TEE key
   release and no concept of an attested quote.
3. **Naive combination is insecure.** Simply "also ask Wiz" fails in two ways: (a) a posture report
   from a *different* or *clean* host can be spliced next to the target enclave's quote; and
   (b) under a fully malicious cloud provider, control-plane posture data is adversary-controlled
   and trusting it degrades, rather than improves, security.

**Goal:** build and evaluate a **context-aware trust broker** that gates decryption-key release on
*fresh, cross-bound* enclave evidence **and** *fresh, signed, environment-bound* posture evidence,
fail-closed, continuously after launch — with an explicit degradation path when the posture
channel itself cannot be trusted.

---

## 2. Positioning against prior art (honest scope of the claim)

We explicitly do **not** claim to invent remote attestation, attestation-gated key release,
continuous attestation, composite attestation of multiple devices, or cloud posture scoring.
Those exist:

| Prior art | What it already does | What it does not do |
|---|---|---|
| **AWS Nitro Enclaves + AWS KMS recipient attestation** (`kms:RecipientAttestation:PCR*` / `ImageSha384`) | Releases keys only to enclaves whose signed NSM quote matches pinned PCR conditions | One-shot / per-decrypt quote conditions only; no control-plane environmental exploitability context |
| **IETF RATS (RFC 9334), EAT (RFC 9711), Veraison / EAR** | Standard roles (Attester, Verifier, Relying Party), evidence formats, appraisal results | Architecture and token formats; does not prescribe fusing cloud posture into release policy |
| **Confidential Containers Trustee (KBS / AS)** | Policy-gated key broker releasing resources on attestation tokens and reference values | Appraises TEE evidence; does not natively cross-bind cloud CNAPP security-graph posture |
| **Keylime** (+ Ruffin et al., DSN 2025) | Continuous TPM/IMA node-integrity re-attestation; documented false-positive & evasion challenges | Watches node's own measured boot/runtime integrity, not surrounding exploitability; motivates our hysteresis design |
| **5G VNF continuous RA (Benedictis et al., arXiv:2510.03219)** | Continuous pod-level RA with policy-driven remediation (evict/restart) | Remediates node/pod integrity drift, not cross-signal quote + environment posture key scoping |
| **Composite CPU+GPU attestation** (NVIDIA NRAS / Azure MAA patterns; composite evidence binding guides) | Combines multiple hardware quotes and binds them to one composite session | Both signals are hardware-rooted TEE evidence; neither is untrusted control-plane security posture |
| **Wiz / CNAPP security graph** | Agentless control-plane correlation of exposure, vulns, IAM into attack paths / toxic combinations | Zero TEE attestation model; implicitly trusts the cloud control plane |

**Narrow novelty claim (Thread A):** a key-release method that (i) requires a fresh hardware-rooted
enclave quote and a separately rooted, signed posture attestation, (ii) **cryptographically binds**
the posture token to the specific enclave's `module_id` and measured host IAM role (`PCR3`) so
cross-host evidence splicing fails closed, (iii) composes both into a five-way decision
(`release`, `release-scoped`, `defer`, `refuse`, `revoke`) including a scoped key envelope that
unlocks aggregate-only computation rather than raw records, and (iv) explicitly conditions posture
weight on the threat-model regime, degrading honestly to quote-only gating when the provider's
control plane is itself treated as adversarial.

A preliminary novelty screen and remaining verification steps are recorded in
`docs/novelty-notes.md`.

---

## 3. System scope (what we build vs. what is stretch)

`original-chipoath-design-spec.md` listed components C1–C7. This proposal scopes **Thread A** to a
laptop-buildable, hardware-independent core that demonstrates and measures the method honestly:

| ID | Original component | Thread-A v0 scope | Where it lives |
|---|---|---|---|
| C1 | Enclave application | **Simulated enclave runtime** implementing the real key-unseal + scope-enforcing sealed-compute protocol on a synthetic payroll/cohort dataset (software isolation boundary, not silicon) | `crates/dev-nsm` (enclave runtime) |
| C2 | Attestation library | Nitro-format CBOR `COSE_Sign1` document parser, normalized `Quote` struct; layout matches documented Nitro fields so real format verification is exercised | `crates/attest` |
| C3 | Verification library | Offline verification: X.509 chain to a pinned root, ES384 (`P-384` + SHA-384) COSE signature, PCR pins, nonce & timestamp freshness, TCB floor, signed result bundles. Runs natively and in WebAssembly in the browser | `crates/attest` |
| C4 | Attestation-gated KMS / Trust broker | Policy engine: hard fail-closed gates + composite context trust score; 5 decisions; ECDH (P-384) → HKDF-SHA384 → AES-256-GCM key envelope wrapping bound to enclave `public_key`; continuous sessions with revocation | `crates/trust-broker` |
| C5 | Client SDK + CLI | Rust CLI (`zythera-cli`) to generate fixtures, run scenarios, verify exported bundles offline from the command line, and run benchmarks | `crates/cli` |
| C6 | Reproducible build / measurement pipeline | **Out of scope for v0 code** beyond deterministic fixture generation from fixed seeds (`Cargo.lock` committed, deterministic CBOR signing). PCR0 pins are derived from explicit enclave image identifiers, not claimed to come from a Nix reproducible build of a real EIF. Stated as a limitation. | documented limitation |
| C7 | Transparency log | Deferred (future work) | — |
| — | Simulator-only NSM PKI + posture emitter | Local 3-tier X.509 PKI (`Root CA -> NSM Intermediate CA -> Enclave/NSM leaf cert`) and a separate posture signing key rooted at an independent `Posture Root CA`. **Real cryptography, simulated trust anchor.** | `crates/dev-nsm` |
| — | Operator console / showcase | Browser application loading the compiled Rust verifier/broker/simulator via **WebAssembly**, plus client-side offline bundle verification and live scenario lab. Deployable as static assets to Vercel or Netlify | `web/` |

### Why simulator-only PKI (and why it is still real verification code)

Generating arbitrary custom quotes (fresh random nonces per request, specific mutated PCR0 values,
expired certificates, stale kernels, spliced environments) requires a signing key. We do not
possess an AWS Nitro hardware signing key and will not present a local signature as AWS hardware.

Therefore:
- All quotes are signed by our local simulated NSM key chaining to our own local **Dev Root CA**.
- The verifier **only** accepts a chain anchored at the configured pinned Root CA fingerprint;
  root trust comes from verifier configuration, never from `cabundle` bytes supplied in the message.
- Every byte of encoding and verification is the real thing: CBOR (RFC 8949) payload map, COSE_Sign1
  (RFC 9052) array and `Sig_structure`, 96-byte raw `r || s` ES384 signatures, X.509 DER certificates
  and chain signatures, ECDH P-384 + HKDF-SHA384 + AES-256-GCM key wrapping, ECDSA-signed result bundles.
- UI and exported bundles carry explicit `trust_anchor: "simulated-dev-root"` labeling so nobody
  mistakes a simulator run for cloud hardware attestation.

---

## 4. Protocol overview (Thread A end-to-end)

### PCR semantics used in the prototype

Aligned with `docs/low-level.md` Step 1, with explicit verification roles:

| PCR | Meaning in prototype | Policy role |
|---|---|---|
| `PCR0` | Enclave image (EIF) measurement (SHA-384, 48 bytes) | Exact measurement pin: mismatch → `refuse` |
| `PCR1` | Kernel + initramfs measurement | TCB patch floor: member of current approved set → OK; known deprecated set → `stale_tcb` (`defer`/`revoke`); unknown → unapproved kernel (`refuse`) |
| `PCR2` | Application / runtime config measurement | Optional exact pin (default pinned for demo) |
| `PCR3` | Parent host IAM role measurement | Cross-bound into the posture token; mismatch between quote `PCR3` and posture claim → `refuse` |

### End-to-end flow

1. **Client seals dataset.** Data owner's dataset is encrypted with a data-encryption key (DEK)
   held by the simulated KMS (AES-256-GCM). Outside the enclave boundary only ciphertext exists.
2. **Challenge.** Trust broker (verifier) issues a single-use random challenge `nonce` bound to a
   `module_id` / session intent.
3. **Quote.** Enclave generates an ephemeral P-384 encryption keypair inside its boundary. NSM
   produces a Nitro-shaped CBOR attestation payload (`module_id`, `timestamp`, `digest: "SHA384"`,
   `pcrs`, `certificate`, `cabundle`, `public_key` = ephemeral enclave pubkey, `nonce`, `user_data`)
   and signs it as `COSE_Sign1` ES384 with the NSM leaf signing key.
4. **Posture.** Posture emitter produces a signed COSE_Sign1 posture report describing network
   exposure, open ports, CVEs (`cvss`, `known_exploited`), IAM privilege level, egress, co-tenant
   alerts, timestamps/TTL, **and `module_id` + `pcr3` of the environment it scanned**. Its signing
   chain roots at the separate pinned **Posture Root CA**.
5. **Trust broker decision.** Broker:
   - verifies quote COSE signature, X.509 chain to pinned NSM root, validity at `now`, nonce match
     and single-use (replay cache), timestamp skew/age, `PCR0`/`PCR2` pins, `PCR1` TCB set;
   - verifies posture COSE signature and chain to pinned Posture root, issuer allowlist, validity
     window and age, **and exact `(module_id, pcr3)` equality with the quote** (defeats cross-host
     splicing);
   - applies policy: hard fail-closed gates first, then context composition according to threat-model
     mode (`HonestButCuriousProvider` vs `FullyMaliciousProvider`), returning one of
     `release`, `release-scoped`, `defer`, `refuse` (and `revoke` during continuous session checks).
6. **Key envelope release & scoped compute.** On `release` or `release-scoped`, broker wraps a key
   envelope `{ dek, scope, issued_at_ms, expires_at_ms, session_id, nonce }` using ephemeral ECDH
   (P-384) with the **attested `public_key` from the quote**, HKDF-SHA384 (info binds scope, expiry,
   session, nonce), AES-256-GCM. Only the enclave's ephemeral private key can open it.
   - `FullRaw` scope: enclave decrypts and may return both raw records and aggregates.
   - `AggregateOnly` scope: measured enclave code refuses raw-row output (`ScopeViolation`) and
     only computes aggregate statistics (count, department means, overall mean salary). Enforcement
     inside the enclave relies on code integrity proven by the pinned `PCR0` — stated explicitly.
7. **Result attestation & offline verification.** Enclave signs
   `SHA384(result_bytes || job_id || quote_nonce || scope || timestamp)` with its attested ephemeral
   P-384 key — the exact `public_key` certified inside the COSE-signed quote (the same key serves
   ECDH unsealing and ECDSA result signing). Any third party runs `zythera-cli
   verify` or the browser's offline verifier on the exported JSON bundle: cert chain → COSE quote
   signature → PCR pins → freshness policy → result signature. No contact with the compute host.

---

## 5. Composite trust policy & five decisions

See `docs/threat-model.md` and `docs/proposal.md` §5 for rationale; exact weights and thresholds are
versioned in `trust-broker` (`PolicyConfig`) and documented in `docs/policy-spec.md` once implemented.

**Hard fail-closed gates (override any score, always `refuse` on new request; immediate `revoke` on
active session re-attestation):**
- COSE signature failure, wrong `alg` header, malformed CBOR, wrong payload digest identifier
- X.509 chain signature failure, untrusted root pin, non-CA intermediate, expired or not-yet-valid cert
- Nonce mismatch, nonce reuse (replay ledger), timestamp outside allowed age/skew window
- `PCR0`/`PCR2` measurement mismatch, unrecognized (`PCR1`) kernel outside approved + known-deprecated sets
- Posture signature/chain failure (when posture is trusted in current threat mode), cross-environment
  binding mismatch (`module_id` or `pcr3` mismatch)

**Context composition (when quote and TCB pass):**

| Condition (honest-but-curious provider mode) | New key request | Active session tick |
|---|---|---|
| Clean/low posture (`score >= release_min_score`), fresh posture | `release` (`FullRaw` scope) | stay active (renew TTL if within bound) |
| Elevated posture (`scoped_min_score <= score < release_min_score`), fresh posture, no hard context trigger | `release-scoped` (`AggregateOnly`, short TTL, early re-attest) | stay active under `AggregateOnly` scope (down-scope if previously `FullRaw`) |
| High risk (`score < scoped_min_score`) without toxic combo, or posture expired/stale | `defer` | first breach: `defer` warning; revoke after `revoke_grace_ticks` consecutive failing ticks (hysteresis against alert flapping) |
| **Toxic combination** active (public exposure AND known-exploited critical CVE AND admin IAM) | `defer` (zero key material released) | `revoke` immediately (active exploitable path to host memory) |
| Known stale TCB (`PCR1` in deprecated set) | `defer` | `revoke` (matches `low-level.md` "defer / revoke" for stale TCB) |

**Malicious-provider fallback (`FullyMaliciousProvider` mode):** posture channel is treated as
adversary-controlled and ignored (`posture_used = false`). Broker runs **quote-only policy**: pinned
measurements, current TCB floor, chain/signature/nonce/timestamp checks still strictly enforced.
`release` is returned with `trust_mode = "quote-only-fallback"` and an explicit warning that
environmental exploitability is not being checked. Side benefit for examiners: we show both the
security gain in the honest-but-curious regime and the honest limit in the malicious-CSP regime.

---

## 6. Milestones & evaluation plan

| Milestone | Dates (target) | Exit criterion (demonstrable artifact) |
|---|---|---|
| M1 — Proposal, threat model, claim sketch | Oct 23–24, 2026 | `docs/proposal.md`, `docs/threat-model.md`, `docs/patent-sketch.md`, `docs/novelty-notes.md` |
| M2 — Pure-Rust crypto core (`attest` + `dev-nsm`) | Oct 27 – Nov 13, 2026 | X.509 chain + COSE_Sign1 ES384 verify, quote/posture parsing, result bundle verify; unit tests passing |
| M3 — Trust broker + scoped KMS + sessions | Nov 16 – Nov 25, 2026 | 5 decisions, cross-bound posture check, ECDH/HKDF/AES-GCM envelopes, quote-only fallback, continuous revoke |
| M4 — Negative-test suite & CLI | Nov 25 – Nov 30, 2026 | All negative vectors (replay, wrong PCR, stale TCB, toxic combo, splicing, forged posture, scope violation) fail closed; `zythera-cli` works offline |
| M5 — Evaluation | Dec 2 – Dec 4, 2026 | Measured component/E2E latency percentiles and attack-detection comparison vs naive quote-only gate in `eval/benchmarks.json` and `docs/evaluation-results.md` |
| M6 — Operator console & WASM showcase | Dec 7 – Dec 10, 2026 | Interactive browser lab, sealed-compute scope demo, offline bundle verifier, live WASM benchmarks, Vercel/Netlify static config |

### Evaluation metrics

1. **Latency:** component timings (CBOR decode, COSE Sig_structure + ES384 verify, X.509 chain verify,
   posture verify, policy evaluation, ECDH+HKDF+AES-GCM wrap) and end-to-end key-release gate p50 / p95 /
   p99 / mean in native release builds. Browser WASM timings reported separately and labeled as WASM.
2. **Detection & error rates:** labeled scenario suite (benign baseline, benign-but-imperfect configs
   that should scope rather than refuse, and hostile scenarios). Compare **naive quote-only gate**
   (checks quote signature + `PCR0` only, no posture, no continuous revoke) against **Thread-A broker**
   on: attack detection rate, false-refusal rate on benign posture variation, and unscoped key leakage
   (raw-data key released when environment is hostile).

---

## 7. Explicit limitations (read aloud in viva before examiner asks)

- **Simulated hardware root.** No AWS hardware-signed quotes are claimed in v0; signatures and cert
  chains are real, but the root of trust is our local simulated Root CA. Adding a real-AWS test-vector
  mode is future work and does not change the broker policy engine.
- **Software enclave isolation boundary.** `dev-nsm` enforces scope in trusted simulator code. On real
  silicon that enforcement is protected by CPU isolation and reproducible-build-measured `PCR0`.
  Reproducible EIF builds (C6) are required before claiming hardware-grade code identity.
- **Side channels & physical attacks remain out of scope.** Spectre, SGX-Step, cache timing, cold boot
  are not mitigated by attestation or posture (see `original-chipoath-design-spec.md` §7).
- **Availability cannot be guaranteed.** An adversary controlling the host can always starve or block
  traffic (denial of service). `defer`/`refuse` protects confidentiality, never liveness.
- **Posture freshness is operational.** Agentless control-plane scans have cadence limits; our
  `max_posture_age_ms` bounds how stale posture may be before the broker stops trusting it.
