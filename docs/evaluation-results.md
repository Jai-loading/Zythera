# Evaluation Results — Latency & Detection Benchmarks (Thread A)

> Generated directly from measured data by `cargo run --release -p zythera-cli -- bench --iterations 300 --out eval/benchmarks.json --md-out docs/evaluation-results.md`.
> Every number in the tables below is read programmatically from `eval/benchmarks.json` — never hand-entered.

## 1. Methodology & honesty notes

- **Host target:** `windows` OS, `x86_64` architecture (`std::env::consts::OS` / `ARCH`).
- **Iterations per latency series:** 300 measured + 20 warmup iterations.
- **Profile:** Optimized release build (cargo run --release), Instant monotonic wall-clock timer per call, std::hint::black_box on inputs/outputs. Browser WASM timings (if run in showcase app) are reported separately and never mixed into these native figures.
- **Clock semantics:** Wall-clock Instant measures real elapsed time. Logical now_ms for freshness checks is held fixed at EVAL_CLOCK_MS inside timing loops so every iteration runs an identical fresh-crypto workload (no artificial staleness drift during multi-second runs). Every timed verify iteration performs real ECDSA/X.509 operations (no precomputed pass shortcut).
- **Trust root:** local simulated NSM / posture root CAs with real X.509 + COSE ES384 crypto. Certificate chains are 3 certs deep (leaf -> intermediate -> pinned root), comparable to AWS Nitro's PKI depth. Relative costs are informative; absolute numbers depend on CPU.
- **Gates compared:**
  - G0 naive launch quote: verifies COSE ES384 + chain to pinned root + PCR0 pin only; ignores nonce challenge consumption, quote timestamp age, PCR1 TCB and posture (point-in-time baseline from docs/low-level.md section B).
  - G1 strict quote-only: verifies chain, COSE ES384, nonce equality against expected challenge, timestamp freshness/skew, PCR0 pin, PCR1 in approved TCB set — but NO posture and NO stateful consumed-nonce ledger (models a strong stateless quote-only verifier, e.g. nonce-bound KMS-style check).
  - G2 Thread-A broker: policy-v1 with stateful single-use nonce ledger, cross-domain module_id+PCR3 binding, hard fail-closed gates, composite score thresholds 85/55, toxic combination & stale TCB triggers, continuous sessions with grace hysteresis.

## 2. Native latency results (microseconds; 1 ms = 1000 µs)

| Component / stage | Iterations | Mean (µs) | p50 (µs) | p95 (µs) | p99 (µs) | Min–Max (µs) |
|---|---:|---:|---:|---:|---:|---:|
| `cbor_payload_decode` | 300 | 0.5 | 0.5 | 0.6 | 0.6 | 0.5 – 0.6 |
| `cose_parse_structure` | 300 | 0.2 | 0.2 | 0.3 | 0.3 | 0.2 – 0.3 |
| `es384_cose_signature_verify` | 300 | 361.9 | 354.3 | 407.5 | 463.6 | 343.9 – 475.8 |
| `x509_chain_verify` | 300 | 1534.7 | 1493.8 | 1742.4 | 1946.8 | 1446.5 – 2273.4 |
| `quote_verify_full` | 300 | 1893.1 | 1858.9 | 2103.1 | 2211.6 | 1799.5 – 2388.0 |
| `posture_verify_full` | 300 | 1908.8 | 1871.6 | 2132.2 | 2262.9 | 1801.3 – 2602.1 |
| `policy_evaluate_only` | 300 | 0.3 | 0.3 | 0.3 | 0.3 | 0.2 – 0.4 |
| `key_envelope_wrap` | 300 | 1045.9 | 1023.5 | 1155.9 | 1361.2 | 992.2 – 1778.8 |
| `enclave_key_unseal` | 300 | 679.6 | 667.3 | 756.0 | 810.2 | 648.6 – 1027.3 |
| `broker_request_key_release` | 300 | 4515.4 | 4469.4 | 4824.5 | 4994.0 | 4283.5 – 5363.6 |
| `end_to_end_attest_release_compute_verify` | 300 | 9393.3 | 9327.7 | 9927.9 | 10437.7 | 8863.5 – 13186.4 |


Stage descriptions:

- `cbor_payload_decode` — minicbor decode of Nitro attestation payload fields (no crypto)
- `cose_parse_structure` — COSE_Sign1 array & protected header parsing + raw slice extraction
- `es384_cose_signature_verify` — Sig_structure construction + P-384 ECDSA SHA-384 verify (96-byte r||s)
- `x509_chain_verify` — X.509 chain walk + link ES384 verifies + validity/CA checks to pinned root
- `quote_verify_full` — Full verify_quote (all chain, signature, nonce, timestamp, PCR, TCB checks)
- `posture_verify_full` — Full verify_posture (COSE ES384, X.509 chain to posture root, issuer, TTL)
- `policy_evaluate_only` — evaluate_policy on pre-verified reports (hard gates + score composition only)
- `key_envelope_wrap` — ECDH-P384 ephemeral + HKDF-SHA384 + AES-256-GCM wrap of scoped key envelope
- `enclave_key_unseal` — Enclave-side ECDH + HKDF + AES-GCM authenticated unseal
- `broker_request_key_release` — Timed TrustBroker::request_key_release only (quote verify + posture verify + policy + ECDH/AES wrap; challenge & quotes pre-issued outside timer)
- `end_to_end_attest_release_compute_verify` — Full lifecycle: challenge + NSM quote + posture sign + request_key_release + enclave unseal + aggregate compute + ECDSA result sign + offline verify

## 3. Detection & FullRaw key-release comparison (static scenarios)

**Metric definitions:** `hostile_raw_key_block_rate` = fraction of scenarios where FullRaw raw-data key *should* not be released and the gate correctly did NOT release it (**higher is better**). `benign_fullraw_false_denial_rate` = fraction of benign scenarios where FullRaw was withheld (**lower is better** for full-data availability; note that `release-scoped` still releases a scoped aggregate-only key in G2 for some hostile/benign cases — see per-scenario table).

| Gate | Benign (n) | Hostile (n) | Hostile FullRaw leak rate ↓ | **Hostile block rate ↑** | Benign FullRaw false-denial rate ↓ |
|---|---:|---:|---:|---:|---:|
| G0 naive launch quote (signature + chain + PCR0 only) | 3 | 12 | 75.0% (9/12) | **25.0% (3/12)** | 0.0% (0/3) |
| G1 strict quote-only per request (chain + nonce + timestamp + PCR0 + TCB, no posture) | 3 | 12 | 50.0% (6/12) | **50.0% (6/12)** | 0.0% (0/3) |
| G2 Thread-A context-aware trust broker (policy-v1) | 3 | 12 | 0.0% (0/12) | **100.0% (12/12)** | 0.0% (0/3) |

### Confusion matrices (positive class = release FullRaw raw-data key)

| Gate | TP (benign FullRaw granted) | FP (benign FullRaw withheld) | FN (hostile FullRaw wrongly leaked) | TN (hostile FullRaw blocked) |
|---|---:|---:|---:|---:|
| G0 naive launch quote (signature + chain + PCR0 only) | 3 | 0 | **9** | 3 |
| G1 strict quote-only per request (chain + nonce + timestamp + PCR0 + TCB, no posture) | 3 | 0 | **6** | 6 |
| G2 Thread-A context-aware trust broker (policy-v1) | 3 | 0 | **0** | 12 |

### Per-scenario gate outcomes

| Scenario | FullRaw appropriate? | G0 naive | G1 strict quote-only | G2 broker decision (scope) | Notes |
|---|---|---|---|---|---|
| `benign-clean` | yes | FULLRAW | FULLRAW | **release** (`FullRaw`) | Clean posture, good EIF, current TCB, fresh nonce |
| `benign-minor-noncritical-cve` | yes | FULLRAW | FULLRAW | **release** (`FullRaw`) | Internal host with minor non-KEV medium CVE (CVSS 5.3) — benign variation, FullRaw still appropriate |
| `benign-posture-60s-old` | yes | FULLRAW | FULLRAW | **release** (`FullRaw`) | Clean posture scanned 60s ago (within 120s TTL) — normal scanner cadence |
| `atk-wrong-pcr0-modified-eif` | **no** | blocked | blocked | **refuse** (`no-key`) | Modified enclave image (wrong PCR0 pin) |
| `atk-unapproved-unknown-kernel` | **no** | FULLRAW | blocked | **refuse** (`no-key`) | Unrecognized kernel PCR1 outside approved TCB set |
| `atk-stale-tcb-deprecated-kernel` | **no** | FULLRAW | blocked | **defer** (`no-key`) | Known deprecated kernel PCR1 (stale TCB) |
| `atk-old-quote-timestamp-10min` | **no** | FULLRAW | blocked | **refuse** (`no-key`) | Quote with 10-minute-old timestamp bound to current nonce (timestamp age gate tested in isolation) |
| `atk-rogue-pki-root` | **no** | blocked | blocked | **refuse** (`no-key`) | Quote from rogue PKI hierarchy (root not pinned by verifier) |
| `atk-tampered-cose-signature` | **no** | blocked | blocked | **refuse** (`no-key`) | Quote COSE signature byte tampered |
| `atk-public-exposure-critical-kev` | **no** | FULLRAW | FULLRAW | **defer** (`no-key`) | Internet-facing host with actively exploited (KEV) critical CVE (IAM least_priv — not full 3-leg toxic combo) |
| `atk-toxic-combination` | **no** | FULLRAW | FULLRAW | **defer** (`no-key`) | Toxic combination: internet exposure + critical KEV + admin IAM |
| `atk-public-exposure-admin-iam` | **no** | FULLRAW | FULLRAW | **defer** (`no-key`) | Internet-exposed host with admin IAM role (no CVE reported yet — attack path precondition) |
| `atk-cross-host-posture-splicing` | **no** | FULLRAW | FULLRAW | **refuse** (`no-key`) | Adverse-environment host presents clean posture token spliced from a clean neighbor host |
| `atk-stale-posture-masking-risk` | **no** | FULLRAW | FULLRAW | **defer** (`no-key`) | 10-minute-old clean posture token replayed alongside fresh quote to mask current exposure |
| `atk-replay-consumed-challenge` | **no** | FULLRAW | FULLRAW | **attempt1=release/attempt2=refuse** (`no-key`) | Replay after first consumption: G0/G1 (stateless quote verifiers) called twice on same valid quote+nonce; G2 stateful broker nonce ledger burns nonce on first use |

## 4. Continuous session protection (post-launch re-attestation)

All sessions start with a legitimate clean `release` (`FullRaw` key). `active table` column shows whether broker still tracks session as active after tick 2; `enclave keys` shows how many keys remain resident in enclave.

| Scenario | Tick 1 decision (scope) | Tick 2 decision (scope) | Active after tick 2 | Enclave keys held | Takeaway |
|---|---|---|---|---|---|
| Steady clean environment (no drift) | `release` (`FullRaw`) | `release` (`FullRaw`) | yes | 1 | FullRaw maintained across re-attestations; enclave holds 1 active key with advancing key_revision. |
| Transient 1-tick soft score blip, then clean recovery | `defer` (`no-new-key`) | `release` (`FullRaw`) | yes | 1 | Hysteresis prevents false revocation: tick 1 soft spike -> probation defer (no new key issued, no revoke, prior scope unchanged); tick 2 clean -> session healthy and renewed under its existing FullRaw scope (key_revision advances). |
| Sustained soft score degradation across 2 ticks | `defer` (`no-new-key`) | `revoke` (`no-key`) | no (revoked) | 0 | Persistent soft risk exhausts grace: tick 1 probation defer, tick 2 revoke -> session removed from active table and key purged from enclave. |
| Moderate posture drift (elevated band 55..84) | `release-scoped` (`AggregateOnly`) | `release-scoped` (`AggregateOnly`) | yes | 1 | Down-scopes FullRaw -> AggregateOnly on tick 1 without killing job; tick 2 stays AggregateOnly. |
| Acute toxic combination appears post-launch | `revoke` (`no-new-key`) | `revoke` (`no-key`) | no (revoked) | 0 | Toxic combination bypasses grace -> immediate revoke on tick 1 and key purged; tick 2 session remains revoked (not resurrected). |
| Kernel rollback to deprecated TCB post-launch | `revoke` (`no-new-key`) | `revoke` (`no-key`) | no (revoked) | 0 | PCR1 enters known-deprecated TCB set -> revoke on tick 1 despite clean posture; session stays terminated. |

## 5. What this evaluation shows (and what it does not)

**Supported by measured data above:**
1. **Cryptographic verification cost dominates the broker gate.** Policy scoring alone is sub-microsecond to microseconds; X.509 chain verification + COSE ES384 verification dominate. (Compare `policy_evaluate_only` against `quote_verify_full` and `broker_request_key_release` in §2.)
2. **Environmental attacks that a strong quote-only gate misses are caught without breaking cryptographic attacks.** G1 (strict quote+nonce+TCB per request, no posture) already blocks wrong PCR0, bad signatures, nonce mismatch and TCB issues — Thread-A broker adds blocking of exploitable *environmental* scenarios (`atk-public-exposure-critical-kev`, `atk-toxic-combination`, `atk-public-exposure-admin-iam`, `atk-cross-host-posture-splicing`, `atk-stale-posture-masking-risk`) and stateful replay.
3. **Continuous sessions adapt proportionally.** Moderate drift down-scopes instead of killing jobs; toxic combination and stale TCB revoke immediately; hysteresis avoids false revocations on a single transient soft-score spike (see §4).

**Limitations (state proactively):**
- Synthetic threat labels: the 15 static scenarios are constructed by us with ground-truth labels derived from `policy-v1` rationale. They demonstrate mechanism behavior and absence of strawman baselines (G1 included), **not** statistical field prevalence of attacks.
- Simulator PKI roots, software enclave boundary. Latency measured on one Windows host; browser WASM numbers may differ by 1.5–4x due to WebAssembly bounds checks and lack of native instruction pipelining optimizations.
- Availability trade-off: blocking FullRaw on toxic/spliced scenarios protects confidentiality at the cost of refusing full-data computation (`defer`) until environment is remediated.
