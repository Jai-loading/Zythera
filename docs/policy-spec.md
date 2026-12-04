# Trust Broker Policy Specification (C4)

> Version: `policy-v1` (2026-11-13). This document is the normative reference for the policy engine
> implemented in `crates/trust-broker`. Where prose summaries differ, `policy-v1` weights and
> thresholds below are authoritative and unit-tested against preset scenarios.

---

## 1. Inputs and decision types

The trust broker consumes **four** authenticated or policy-owned inputs on each evaluation:

1. `quote_report`: output of `attest::verify::verify_quote` at `now_ms` against a broker-issued,
   single-use `nonce` (checked against broker nonce ledger, not just quote self-report).
2. `posture_report`: output of `attest::verify::verify_posture` at `now_ms` (skipped/ignored in R2).
3. `threat_model`: `HonestButCuriousProvider` (R1) or `FullyMaliciousProvider` (R2).
4. `session_context`:
   - `NewRequest` — initial key request.
   - `ActiveSession { session_id, current_scope, consecutive_soft_failures }` — periodic continuous
     re-attestation of an already-established session.

### Five decisions (`Decision`)

| Decision string | Meaning | Key material released in response? |
|---|---|---|
| `release` | Full raw computation allowed for TTL | Yes — `FullRaw` envelope |
| `release-scoped` | Only aggregate statistics allowed; short TTL and early re-attest | Yes — `AggregateOnly` envelope (on initial request, renewal, or down-scope) |
| `defer` | Do not release (new request) or hold renewal during grace window (session probation) | **Never** |
| `refuse` | Terminal rejection of this key request | **Never** |
| `revoke` | Active session terminated immediately; any held key invalidated logically by session table and enclave session binding | **Never** |

**Probation scope rule (`defer` with `session_probation = true`):** probation withholds *renewal* of key material
and increments `consecutive_soft_failures`, but does **not** change `session.current_scope`. Any key already held
inside the enclave stays bounded by its already-issued `expires_at_ms` TTL. If posture recovers before grace is
exhausted, renewal proceeds at the session's unchanged scope (if that scope was `AggregateOnly`, monotonic scope
prevents auto-upgrading it to `FullRaw`; if scope remained `FullRaw` because scope was never down-scoped, recovery
renews `FullRaw`). Scope reduction is performed explicitly by `release-scoped` (`down_scoped = true`).

Note on active sessions: `refuse` is never returned for an already-established session — refusing a
*new* key does not remove a key the enclave may already hold. Active sessions that violate non-overridable
gates get `revoke`. `defer` on an active session means **renewal held during grace window** (probation
with a bounded `grace_ticks_remaining` countdown), and `revoke` follows once grace is exhausted.

---

## 2. Layer 0: stateful challenge / nonce ledger (broker-owned)

1. Caller invokes `issue_challenge(now_ms)` → broker generates 32 random bytes (from seeded CSPRNG in
   simulator) and stores `nonce -> expiry (now_ms + max_quote_age_ms)` in `pending_nonces`.
2. Enclave requests NSM quote over `(public_key, nonce)` and broker evaluates quote with `expected_nonce = nonce`.
3. On `request_key_release`:
   - If `nonce` is **absent from `pending_nonces`** (never issued, already consumed, or expired challenge)
     → `refuse` with reason code `nonce_replay_or_unissued` (`refuse` class, zero key release). This single
     rule defeats both replays of previously consumed requests and self-chosen nonces.
   - If present → **remove from `pending_nonces` immediately** (single-use burn before policy runs,
     so a refused attempt cannot be retried with the same challenge). Then run `verify_quote`.

During continuous re-attestation (`reattest_session`) the enclave must likewise obtain a **fresh broker
challenge** and a fresh quote binding it; stale or reused nonces trigger `revoke` on the active session.

---

## 3. Layer 1: hard fail-closed gates (non-overridable by trust score)

Evaluated in order; any failure short-circuits to `refuse` (`NewRequest`) or `revoke` (`ActiveSession`).

| Gate | Condition checked | Failure reason code |
|---|---|---|
| G1 | Nonce in broker-issued pending ledger and unconsumed; burned atomically | `nonce_replay_or_unissued` |
| G2 | Quote `hard_gates_ok == true` (COSE ES384, X.509 chain to pinned NSM root, `CA`/`KeyUsage`, cert validity at `now`, timestamp freshness/skew, `PCR0` pin, `PCR2` pin if set, `PCR1` in approved or deprecated set — unknown `PCR1` fails here) | `quote_hard_gate_failed` (with underlying `QuoteFailureClass` and failing check IDs) |
| G3 | Known stale TCB (`quote.stale_tcb == true`, i.e., `PCR1` in `deprecated_pcr1_hex`) | `stale_tcb` → `defer` on `NewRequest`, **`revoke` on `ActiveSession`** (per `docs/low-level.md` "defer / revoke") |
| G4 | If `threat_model == HonestButCuriousProvider` (R1): posture `hard_gates_ok == true` (posture COSE ES384, X.509 chain to pinned Posture root, cert validity, issuer allowlist, `pcr3` 48-byte shape, timestamp not beyond skew) | `posture_hard_gate_failed` (forged/untrusted/issuer-mismatch posture fails closed in R1) |
| G5 | If `threat_model == HonestButCuriousProvider` (R1): cross-domain environment binding `posture.module_id == quote.module_id` **AND** `posture.pcr3 == quote.pcrs[PCR3]` | `environment_binding_mismatch` (defeats cross-host splicing A10) |

In **R2 (`FullyMaliciousProvider`)**, gates G4 and G5 are **skipped** (`posture_used = false`, `trust_mode = "quote-only-fallback"`). All G1–G3 quote gates remain strictly enforced — dropping posture never relaxes hardware evidence checks.

---

## 4. Layer 2: composite context trust score (`score_posture`)

For R1 (and computed for display in R2 but **not used** to gate), starting score = `100`, subtract integer
penalties and clamp into `0..=100`:

### Penalty components (integers)

| Signal | Rule | Penalty |
|---|---|---|
| `network_exposure` | `private` / `internal` / `public` | `0` / `8` / `26` |
| High-risk open ports | Ports in `{22, 3389, 445, 2375, 5985}` | `+3` each, capped at `+9` |
| Exposure subtotal | Sum of above two | capped at `35` |
| Vulnerabilities (per CVE `v`) | CVSS ≥ 9.0 → `14`; CVSS ≥ 7.0 → `8`; CVSS ≥ 4.0 → `4`; else `1`. If `v.kev` (`known_exploited`): **add `+12`** | summed, capped at `40` |
| IAM privilege | `least_priv` → `0`; `broad` → `10`; `admin` → `24` | `0` / `10` / `24` |
| Unencrypted/unmonitored egress | `unencrypted_egress == true` | `6` |
| Co-tenant alerts | `co_tenant_alerts` | `min(4 * alerts, 12)` |
| Toxic combination surcharge | `internet_exposed && critical_kev && admin_iam` | `+35` |

`total_penalty = min(sum(all above), 100)` → **`trust_score = 100 - total_penalty`** (`0..=100`).

### Context triggers and thresholds

- **Toxic combination (`toxic_legs` all three true):** hard context trigger, independent of score —
  `NewRequest` → `defer` (zero key release), `ActiveSession` → `revoke` immediately (bypasses hysteresis).
- `release_min_score` default = **`85`**
- `scoped_min_score` default = **`55`**
- `revoke_grace_ticks` default = **`2`** (number of consecutive soft-failure ticks tolerated before `revoke`)

### Outcome matrix for R1 (`HonestButCuriousProvider`)

When G1–G5 pass (note G3 stale TCB handled above):

| Condition | `NewRequest` | `ActiveSession` |
|---|---|---|
| `toxic_combination == true` | `defer` (`AggregateOnly` never issued) | `revoke` immediately |
| `score >= 85` (fresh posture) | `release` → `FullRaw` envelope, TTL `full_ttl_ms` = `180_000` (3 min), `reattest_after_ms` = `60_000` | if currently `FullRaw`: `release` renews `FullRaw` envelope; if currently `AggregateOnly`: renews `release-scoped` at short TTL (**no mid-session upgrade** — conservative monotonic privilege) |
| `55 <= score < 85` | `release-scoped` → `AggregateOnly` envelope, TTL `scoped_ttl_ms` = `60_000` (1 min), `reattest_after_ms` = `15_000` (15 s) | if currently `FullRaw`: **down-scope** → `release-scoped` (`AggregateOnly`) envelope (`down_scoped_from_full = true`); if currently `AggregateOnly`: renew `release-scoped` short TTL. Reset `consecutive_soft_failures = 0` |
| `score < 55` (without toxic combo) **or** `posture.stale_posture == true` | `defer` (zero key release; stale posture also yields `defer`) | soft failure: increment `consecutive_soft_failures`. If `consecutive_soft_failures < revoke_grace_ticks` → `defer` (probation, no key renewal, `grace_ticks_remaining` reported). Else → `revoke` and remove session |

### Outcome matrix for R2 (`FullyMaliciousProvider` — quote-only fallback)

Posture claims and staleness are ignored for decisions (`posture_used = false`):

| Quote condition (after G1–G3) | `NewRequest` | `ActiveSession` |
|---|---|---|
| Current TCB, all quote gates pass | `release` → `FullRaw` envelope with normal TTL, `trust_mode = "quote-only-fallback"`, explicit warning reason | renew `FullRaw` (`release`) or keep existing scoped without elevation; returns `trust_mode = "quote-only-fallback"` |

### Monotonic scope safety property

Within one session, scope can move `FullRaw -> AggregateOnly` (down-scope on risk rise) or stay unchanged,
and a key is only ever released with `AggregateOnly` scope on `release-scoped` decisions. Escalation back to
`FullRaw` always requires passing a fresh initial `request_key_release` policy evaluation with `score >= 85`
(and a fresh single-use challenge nonce), never silently via background renewal.

---

## 5. Key envelope cryptography (`policy-v1`)

On `release` or `release-scoped`:

1. `dek` = 32-byte data key for the dataset vault (in simulator: KMS dataset DEK, encrypted at rest in vault).
2. Fresh KMS ephemeral P-384 keypair `(kms_eph_sk, kms_eph_pk)` generated per wrap.
3. `shared = ECDH(kms_eph_sk, quote.public_key)` (48-byte P-384 shared x-coordinate). Enclave computes
   the mirror `ECDH(enclave_eph_sk, kms_eph_pk)`. `public_key` comes from the **verified quote payload**, so a
   host substituting its own public key invalidates the COSE signature (attack A14).
4. `wrap_key = HKDF-SHA384(ikm=shared, salt=nonce, info=wrap_info)` (32 bytes) where `wrap_info` binds ONLY
   values both sides know **before** decryption:
   `wrap_info = "private-compute/key-wrap/v1\0" || lp(session_id) || enclave_public_key_sec1`
   (`lp(x) = u32le(len(x)) || x`). *(Spec clarification 2026-11-18: scope/expiry cannot sit inside KDF info
   because recipient must derive `wrap_key` prior to decrypting; scope integrity comes from AEAD tag below.)*
5. `envelope_plaintext = JSON { "dek_hex", "scope", "issued_at_ms", "expires_at_ms", "session_id", "job_id" }`.
6. `ciphertext = AES-256-GCM(wrap_key, nonce12).encrypt(Payload { msg: envelope_plaintext, aad: aad(job_id) })`
   with `aad(job_id) = "private-compute/key-wrap-aad/v1\0" || lp(job_id)` and 12-byte random nonce from broker RNG.
   GCM tag verification runs **before** plaintext is returned: altering scope/expiry inside ciphertext or
   passing wrong `job_id` AAD yields `DecryptionFailed`.
7. Envelope wire format `WrappedKeyEnvelope { eph_public_key_hex, nonce_hex, ciphertext_hex, scope_label_untrusted }`.
   `scope_label_untrusted` is for human display only; enclave only honors **inner** `scope` recovered from
   authenticated decryption. Enclave additionally verifies inner `session_id` and `job_id` equal expected values
   and rejects unseal when `now_ms >= expires_at_ms`.

### Enclave compute rules after unseal

- Enclave rejects unseal if `now_ms >= expires_at_ms` (`KeyExpired`).
- Enclave refuses `FullRows` compute operation unless unsealed inner `scope == "FullRaw"`
  (`ScopeViolation`, zero result bundle signed).
- Enclave refuses compute if `now_ms > expires_at_ms` (key TTL enforced locally, so offline enclave keys
  self-expire even if continuous re-attestation channel is jammed — fail-closed liveness for confidentiality).
- Enclave computes scoped result and signs `AttestationBundle` with its quote-certified `public_key`.
