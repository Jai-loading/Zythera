# Threat Model & Trust Boundaries (Thread A)

> Companion to `docs/proposal.md`. This file is the authoritative statement of who the adversary is,
> what we trust, what is out of scope, and how we degrade when a trust assumption breaks.

---

## 1. Actors and roles (IETF RATS vocabulary, RFC 9334)

| Role (RATS) | Concrete component in this project | Runs where | Trusted for |
|---|---|---|---|
| **Attester** | Enclave instance requesting keys (generates ephemeral keypair, holds quote) + host parent (implicitly measured in PCR3) | Untrusted cloud | Only as far as its silicon-signed quote proves (in v0: simulated NSM root) |
| **Evidence sources (auxiliary)** | Posture emitter reading control-plane security state | Provider control plane (Wiz-style agentless scan) | Only in the `honest-but-curious` threat regime, and only when signed & cross-bound |
| **Verifier** | `attest` crate (signature/chain/nonce/PCR appraisal) + policy appraisal in `trust-broker` | Data owner / relying-party controlled (never on compute host) | Correct cryptographic verification and reference values |
| **Relying Party / Key Broker** | `trust-broker` decision engine + sealed KMS key envelope wrapper | Data-owner controlled | Holding master KEK/DEKs; applying release/scoping/defer/refuse/revoke policy; wrapping keys only to quote-certified `public_key` |
| **Reference Value Provider** | Policy owner pinning expected `PCR0` (EIF), approved/deprecated `PCR1` kernels, `PCR2` config, NSM Root CA fingerprint, Posture Root CA fingerprint | Data owner | Correctness of pinned "known-good" measurements |

Trust roots are **pinned by configuration** in the verifier/broker:
- `nsm_root_cert_sha384` (fingerprint of trusted Root CA cert DER) — supplied out-of-band. Roots
  presented inside an untrusted `cabundle` are ignored as trust anchors.
- `posture_root_cert_sha384` (fingerprint of trusted Posture Root CA cert DER) — separate key and
  hierarchy from NSM root, because silicon/hardware attestation and cloud-control-plane posture have
  different operators and compromise profiles.

---

## 2. Adversary capabilities (in scope)

We separate two adversary regimes explicitly instead of hand-waving one model over both.

### Regime R1 — `HonestButCuriousProvider` (primary evaluation regime)

The cloud provider's control plane reports security posture honestly (it does not forge posture
tokens or lie to its own posture scanners), **but** the environment surrounding the enclave can be
exploitable or hostile:
- Host OS / hypervisor / container runtime / parent VM processes are compromised or curious (standard
  confidential-computing adversary: can read all non-enclave RAM, intercept/replay/modify vsock or
  network traffic, drop messages, reorder messages).
- Adjacent/co-tenant workloads, exposed management ports (SSH/RDP/API), or reachable internal services
  create attack paths toward the parent instance hosting the enclave.
- Security group misconfiguration opens internet reachability; IAM role attached to the parent host
  is over-privileged (`broad` or `admin`); unpatched CVEs (including CISA-KEV-style known-exploited
  vulnerabilities) exist on reachable host services; unencrypted/unmonitored egress paths exist.
- Network attacker replays previously captured quotes or posture tokens, splices a clean posture
  report from host B next to a quote from compromised host A, or relays challenges.

**Why posture helps in R1:** the trust broker does not need to trust host *software* to read RAM (it
does not); it uses signed, cross-bound posture only as an additional conditional signal about
*environmental exploitability* that a CPU quote cannot see.

### Regime R2 — `FullyMaliciousProvider` (explicit calibration / fallback regime)

The cloud provider itself (or an adversary with control of its control plane / posture pipeline)
actively lies about environment posture, forges benign-looking posture responses, suppresses scan
results, or feeds the broker stale "clean" reports.

- Posture can no longer raise trust above what hardware attestation proves. Trusting it would be
  *worse than baseline* (false sense of environmental safety).
- **Design rule:** the relying party configures `threat_model = FullyMaliciousProvider`. Broker sets
  `posture_used = false`, ignores posture scores/triggers completely, and gates strictly on quote
  evidence (chain, COSE ES384, nonce, timestamp, `PCR0`/`PCR2` pins, current `PCR1` TCB).
- Decision responses explicitly carry `trust_mode = "quote-only-fallback"` and a warning string so
  downstream consumers and auditors can never confuse this with full context-aware assurance.
- Following Scopelliti et al. (SysTEX'24), we state plainly: even in quote-only mode, full protection
  from infrastructural threats is not guaranteed — hardware isolation still rests on the silicon root
  and correct measurement pinning, and availability remains host-controlled.

---

## 3. In-scope attack list (all must fail closed or degrade safely)

| # | Attack / failure | Mechanism attempted by adversary | Defense layer | Expected outcome |
|---|---|---|---|---|
| A1 | **Quote replay** | Re-send a previously valid quote + captured key request | Broker nonce challenge match + single-use nonce ledger | `refuse` (`nonce_mismatch` or `nonce_replay`) |
| A2 | **Future-dated / stale quote** | Reuse old quote with old timestamp or forge skewed timestamp | Signed `timestamp` checked against `now` (`max_quote_age_ms`, `max_clock_skew_ms`) | `refuse` |
| A3 | **Tampered binary / EIF** | Run modified enclave code, report real `PCR0` or lie in payload | Signature covers `pcrs`; policy compares `PCR0` against pinned measurement | `refuse` (`measurement_mismatch`) |
| A4 | **Tampered quote byte** | Flip a bit in payload/signature/protected header | COSE `Sig_structure` exact byte reconstruction + ES384 verify | `refuse` (`cose_signature_invalid`) |
| A5 | **Wrong root / rogue PKI** | Self-mint Root CA, put it in `cabundle`, sign fake chain | Root trust only from verifier-pinned fingerprint; intermediates must have CA=true and valid issuer signatures | `refuse` (`untrusted_root` / `chain_invalid`) |
| A6 | **Expired / not-yet-valid cert** | Use old leaked NSM key after cert expiry, or backdated cert | Every cert in chain checked against `now` (`not_before <= now <= not_after`) | `refuse` |
| A7 | **Stale TCB / kernel rollback** | Boot known vulnerable old kernel (`PCR1` in deprecated set) with genuine EIF (`PCR0` OK) | `PCR1` TCB allowlist / deprecated set | `defer` (new) / `revoke` (active session) |
| A8 | **Unknown kernel** | Boot unrecognized kernel not on approved list | Fail closed on unknown `PCR1` (only explicit approved set accepted) | `refuse` |
| A9 | **Toxic combination** | Quote valid + clean enclave code, but host has public IP + KEV critical CVE + admin IAM | Security-graph toxic-combination rule + composite score | `defer` (new) / `revoke` (active session); **never `release`** |
| A10 | **Cross-host posture splicing** | Pair clean posture token from host B with enclave quote from compromised host A | Posture token carries `module_id` and `pcr3`; broker requires exact equality with quote `module_id` and `pcrs[3]` | `refuse` (environment binding mismatch — hard gate even though both tokens are individually well-signed!) |
| A11 | **Posture replay / staleness** | Reuse an hour-old "clean" posture scan to mask new exposure | Posture `timestamp` + `valid_for_ms` + `max_posture_age_ms` checked against `now` | `defer` (new) / grace-tick then `revoke` (session) |
| A12 | **Forged / mutated posture token** | Alter CVE list or exposure in posture payload after signing | Posture is a COSE_Sign1 ES384 token chained to pinned Posture Root CA | `refuse` (when posture trusted in R1) |
| A13 | **Scope escalation inside enclave** | With `AggregateOnly` key envelope, request raw salary rows | Enclave enforces scope from signed/wrapped key envelope before emitting output; scope bound into HKDF info and signed result metadata | Raw export rejected (`ScopeViolation`); aggregate computation succeeds |
| A14 | **Key recipient substitution** | Swap `public_key` in quote payload to attacker's key to steal DEK | `public_key` is inside the signed COSE payload; ECDH wraps to the key inside the verified quote only | Signature breaks (`refuse`); wrapped envelope unreadable by attacker |
| A15 | **Result forgery / replay by host** | Host fabricates output or replays an old result for a new job | Result digest signature binds `(result_hash, job_id, quote_nonce, scope, timestamp)` under enclave signing key bound to bundle | Offline bundle verification fails |

### Why A10 (cross-host splicing) is a centerpiece of our design

Both tokens in A10 pass their individual cryptographic checks: the quote is genuinely signed by a
trusted NSM key, and the posture report is genuinely signed by the trusted posture emitter. A naive
fusion ("verify quote OK && verify posture OK && posture score OK") **passes A10**.

Our defense is *cross-domain claim binding*: the posture report asserts which `(module_id, pcr3)`
environment it scanned, and the broker requires that assertion to equal the quote's own `module_id`
and `pcrs[3]`. `PCR3` itself is signed inside the NSM quote (parent host IAM role measurement), so
an attacker cannot rewrite `module_id` or `PCR3` inside the quote without breaking the ES384
signature. Binding them in policy eliminates splice-based privilege laundering from a clean
neighboring VM. (We include a dedicated negative test for this and measure it in evaluation.)

---

## 4. Out-of-scope threats (never silently claimed)

1. **Microarchitectural side channels:** Spectre/Meltdown-class, SGX-Step page-fault timing, cache
   (`Prime+Probe`), branch target injection, DVFS/voltage/frequency side channels. Attestation does
   not stop these. Mitigations belong to enclave software (constant-time code, data-oblivious memory
   access, short secret lifetimes).
2. **Physical attacks:** decapsulation, bus probing, DRAM cold-boot, fault injection (glitching).
3. **Denial of service / availability attacks:** a hostile host can always drop traffic, starve CPU,
   or refuse to deliver quotes to the broker. Fail-closed gating chooses *confidentiality over
   availability*.
4. **Supply-chain compromise of enclave source or signing keys:** if the developer ships backdoored
   code and pins its `PCR0`, attestation faithfully proves that backdoored code is running.
   Reproducible builds (C6) and reviewable source mitigate this operationally; they are not replaced
   by attestation.
5. **Posture scanner blind spots in R1:** even an honest control-plane scanner can miss zero-days or
   uninstrumented paths. Posture is *risk reduction*, not proof of environment safety. This is why
   broker keys are short-lived and re-attestation is continuous.
6. **Compromised relying-party policy configuration:** a data owner who pins a permissive policy or
   wrong root key undermines their own gate.

---

## 5. Key hierarchy & cryptographic binding summary

```
NSM Root CA (pinned fingerprint in verifier)
  └── NSM Intermediate CA (in cabundle, CA=true, signature verified)
        └── NSM leaf signing cert (in payload `certificate`)
              └── signs COSE_Sign1 over Nitro payload containing:
                    pcrs[0..3], module_id, timestamp, nonce,
                    public_key  <-- enclave's ephemeral ECDH P-384 public key

Posture Root CA (separate pinned fingerprint in verifier)
  └── Posture Intermediate / Signer cert (in posture COSE cabundle or single-signer chain)
        └── signs COSE_Sign1 posture token containing:
              module_id, pcr3 (must equal quote's module_id & pcrs[3]), timestamp, valid_for_ms, posture claims

KMS master key (never leaves broker)
  └── per-release DEK (32 bytes)
        wrapped via:
          shared = ECDH_ephemeral(KMS_ephemeral_sk, enclave_public_key_from_quote)
          wrap_key = HKDF-SHA384(shared, salt=nonce, info="pc-wrap-v1" || scope || expiry || session_id)
          ciphertext = AES-256-GCM(wrap_key, DEK_envelope)
```

The enclave ephemeral private key is generated inside `EnclaveInstance` and never serialized into
any public struct, JSON response, or bundle. In tests we assert that serialized bundles and broker
responses contain **no private key material** and (when refused/deferred) no unwrap-able key envelope.
