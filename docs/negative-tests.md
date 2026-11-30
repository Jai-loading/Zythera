# Negative-Test Suite — Fail-Closed Verification Matrix

> Status: implemented & passing (`cargo test --workspace` = **67 tests passing**, 0 failures; of which
> `negative_fail_closed_suite.rs` contains **17 adversarial tests** covering every attack A1–A15 in
> `docs/threat-model.md` plus two hostile-host boundary cases).

Run commands:

```bash
# Full workspace suite
cargo test --workspace

# Just the named A1–A15 fail-closed catalog (prints test names with --list)
cargo test -p dev-nsm --test negative_fail_closed_suite
cargo test -p dev-nsm --test negative_fail_closed_suite -- --list
```

---

## A1–A15 mapping to executable tests

| Attack ID (threat model) | Test function in `crates/dev-nsm/tests/negative_fail_closed_suite.rs` | Expected & verified outcome |
|---|---|---|
| **A1 — Quote replay** | `a01_quote_replay_rejected_by_single_use_ledger` | First request `release` (`FullRaw` envelope); replaying exact captured quote + nonce + posture → `refuse` (`nonce_replay_or_unissued`), `wrapped_key = null` |
| **A2 — Stale / future-dated quote** | `a02_stale_and_future_quote_timestamps_rejected` | Quote signed with old timestamp (-10 min) or future timestamp (+10 min beyond 5s skew) → `refuse` (`TimestampInvalid`), no key |
| **A3 — Tampered binary / PCR mismatch** | `a03_tampered_binary_wrong_pcr0_and_pcr2_refused` | Wrong `PCR0` (modified image) or wrong pinned `PCR2` → `refuse` (`MeasurementMismatch`) despite clean posture |
| **A4 — Tampered COSE byte** | `a04_tampered_cose_quote_or_signature_rejected` | Flipping 1 bit in COSE signature breaks ES384 check (`cose_es384_signature` fails) → `refuse` |
| **A5 — Rogue root in `cabundle`** | `a05_rogue_root_and_self_minted_pki_refused` | Attacker's own PKI chain (even with attacker root in `cabundle`) fails chain to **pinned** root → `refuse` (`Unverifiable`) |
| **A6 — Expired / not-yet-valid cert** | `a06_expired_and_not_yet_valid_certificates_refused` | Expired leaf chain or future-dated chain pinned at root still fails `cert_validity` checks at `now` → `refuse` |
| **A7 — Stale TCB (known deprecated kernel)** | `a07_stale_tcb_defers_new_and_revokes_active` | `PCR1` in deprecated set → `defer` (zero key) on new request; `revoke` on active session (matches `low-level.md`) |
| **A8 — Unapproved / unknown kernel** | `a08_unapproved_unknown_kernel_pcr1_refused` | `PCR1` in neither approved nor known-deprecated set → `refuse` (`UnapprovedKernel`, fail closed on unknown TCB) |
| **A9 — Toxic combination** | `a09_toxic_combination_never_releases_key` | Public IP + critical KEV CVE + admin IAM → `defer` on initial request (`wrapped_key = null`, zero sessions opened); `revoke` on active session (also tested in `broker_integration.rs`) |
| **A10 — Cross-host posture splicing** | `a10_cross_host_posture_splicing_and_pcr3_rotation_refused` | Clean posture from another `module_id` OR rotated `PCR3` (both individually valid & signed by real posture key!) → `refuse` (`environment_binding_mismatch`) |
| **A11 — Stale posture replay** | `a11_stale_posture_deferred_on_new_and_revoked_after_grace_on_session` | Posture older than TTL → `defer` on new request (no key); on active session, tick 1 → `defer` probation (no key renewal), subsequent grace-exhausting tick → `revoke` |
| **A12 — Forged posture by attacker emitter** | `a12_forged_or_rogue_signed_posture_refused` | Attacker-signed "clean" posture from untrusted Posture root fails pinned posture chain → `refuse` (`posture_hard_gate_failed`) |
| **A13 — Scope escalation inside enclave** | `a13_scope_escalation_blocked_and_relabel_bundle_rejected` | Enclave granted `AggregateOnly` rejects `FullRows` compute with `ScopeViolation` (no bundle); computing aggregates succeeds and verifies offline; relabeling bundle `scope = FullRaw` fails offline verification |
| **A14 — Key recipient substitution** | `a14_recipient_key_substitution_breaks_cose_signature` | Attacker swaps `public_key` inside CBOR payload to their own key while keeping original NSM signature → COSE signature fails → `refuse`; broker wraps only to verified quote `public_key` |
| **A15 — Result forgery / metadata relabeling** | `a15_result_forgery_and_metadata_relabel_fail_offline_verification` | Changing `job_id` or `session_id` on a signed result bundle breaks `result_signature` under quote's `public_key` → offline verifier `valid = false`; malformed JSON returns structured failure without panic |

## Additional hostile-host boundary tests in the same suite

| Test | Property proved |
|---|---|
| `bonus_host_drops_revoke_still_bounded_by_local_key_ttl` | Even if the host **drops `revoke` messages and jams re-attestation**, keys self-expire inside the enclave at `expires_at_ms` and are purged on use attempt — revocation confidentiality does not depend on the host delivering revocation signals |
| `bonus_unsolicited_key_envelope_on_defer_ignored_by_enclave` | Enclave ignores `wrapped_key` attached to non-release decisions (`defer`/`refuse`): a deceptive host response carrying `decision: "defer"` plus an old valid envelope installs **zero** keys |

## Cross-referenced suites elsewhere in the workspace

- `crates/dev-nsm/tests/broker_integration.rs` — replay with `quote_report.ok == true`, cross-host binding, grace hysteresis, monotonic no-upgrade, R2 malicious-provider fallback dropping toxic/forged/cross-host posture while still refusing bad PCR0, JSON responses never leak DEK or enclave private scalar.
- `crates/dev-nsm/tests/bundle_verification.rs` — tampered scope label, display-JSON tampering, swapped quote public key, excessive key TTL, archived verification at issuance vs wall-clock freshness.
- `crates/dev-nsm/tests/enclave_runtime.rs` — mid-session `FullRaw -> AggregateOnly` overwrite + rejection of host rollback replay (`key_revision`), local purge on `revoke`, KMS-authenticated `trust_mode` propagation into signed result bundles (`quote-only-fallback` bundles verify cleanly offline with their true assurance label).
- `crates/trust-broker/src/kms.rs` unit tests — outer `scope_label_untrusted` tamper ignored, AEAD AAD mismatch fails decryption, attacker ECDH key cannot unseal envelope.

## What these tests do NOT prove (honesty boundary)

- Unit/integration tests prove our **software logic and cryptography** behave per spec under the simulated root. They do **not** prove an AWS Nitro NSM issued any document (simulated root only) and do **not** provide hardware enclave memory isolation (simulated enclave boundary in Rust process memory).
- Side-channel resistance, physical tamper resistance and host availability are out of scope (see `docs/threat-model.md` §4).
