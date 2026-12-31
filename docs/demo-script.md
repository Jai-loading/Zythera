# 5-Minute Live Demo Script (Trust Lab Web App)

Use this when showing the project to an examiner, teammate, recruiter, or reviewer. Everything runs locally in the browser from static files.

## Start the app

```bash
cd web
npm ci
npm run dev          # prints a local URL like http://localhost:5173
# — or serve the production build:
# npm run build && npm run preview   # http://localhost:4173
```

> One-sentence framing while it opens:
> “A TEE quote proves which enclave binary booted. It says nothing about whether the surrounding host’s firewall, patch level or IAM role just became exploitable. This is a key-release broker that checks both, continuously.” The 5-step strip at the top shows the whole flow: Attest → Posture → Bind → Decide → Unseal.

---

## Minute 0–1: Clean release (the happy path)

1. Stay on **Lab**. In group **1 · Posture risk landscape**, click **Clean**.
2. Point to the result:
   - Decision shows **RELEASE** with score **100**.
   - Scope is **FullRaw** (raw records and aggregates).
   - Expand **Step-by-step verification trace** — point out that real checks ran: X.509 chain to the pinned root, 96-byte ES384 signature over `Sig_structure`, nonce match, PCR0 pin, PCR1 TCB floor, then posture signature + `module_id`/`PCR3` binding.
3. Say: “Notice the ciphertext under the result. The key envelope is wrapped with ECDH P-384 + HKDF-SHA384 + AES-256-GCM to the exact `public_key` certified inside the quote. Even if an attacker changes the outer scope label, decryption uses the authenticated inner envelope.”

## Minute 1–2: Why quote-only is not enough (environmental attacks)

1. Click **Public IP** in group 1.
   - Result is **RELEASE-SCOPED** with score **74** and scope **AggregateOnly**.
   - Say: “The enclave is still running the exact pinned binary — quote-only KMS policy would hand over the full key. Here the environment carries elevated risk, so we release a narrower key.”
2. Click **Compute** tab, then click **Decrypt & Export Raw Rows**.
   - Red denial card appears with **ScopeViolation**. No result bundle is signed.
   - Say: “The measured enclave code refuses raw rows under an AggregateOnly envelope before producing output.”
3. Click **Compute Aggregate Stats**.
   - Aggregates compute (12 records, department breakdown), `rows: null` (redacted), and the result bundle passes offline verification.

## Minute 2–3: Toxic combination & cross-host splicing

1. Go back to **Lab** and click **Toxic combo**.
   - Decision is **DEFER**, score **0**, and **no key material** is released. All three legs light up (internet exposed, critical KEV, admin IAM).
2. Click **Host splice (A10)** in group 3.
   - Decision is **REFUSE**, and reason codes include `environment_binding_mismatch`.
   - Point to the trace: quote verification **passed** and posture verification **passed** individually — both tokens are genuinely signed — yet binding rejects it.
   - Say: “That is the failure mode of bolting Wiz onto KMS with an AND. A clean neighbor’s genuine posture report gets rejected here because its `module_id` and `PCR3` do not match the quote’s.”

## Minute 3–4: Continuous re-attestation, down-scoping and revocation

1. Click **Clean** → this opens a clean session with a `FullRaw` key. Note `session_id` in **Continuous sessions** table (focus session).
2. Do **not** click a new-key preset. Instead, click **Customize** to open **Environment knobs** and change:
   - Network exposure → **internal**, and open **SSH port 22**, and IAM → **broad**.
   - Watch **Preview score** in the knobs card update immediately (from Rust), then click **Re-attest focused now**.
   - Expected: **release-scoped**, `down_scoped` note, session scope in table moves to **AggregateOnly**, enclave raw rows now blocked while aggregates still work.
3. Now set knobs to a toxic combination (or click **Toxic combo** preset to load knobs — note that clicking a preset button runs a fresh *new* key request, so for pure session re-attestation use the knobs + **Re-attest focused now**) and click **Re-attest focused now**.
   - Expected on the existing session: **REVOKE**. Session leaves the active table, and **Inside enclave** shows its key purged.
4. Mention the hostile-host backstop: “Even if the attacker’s host blocks re-attestation and drops our revoke messages, the envelope’s local TTL makes the enclave refuse and purge the key at `expires_at_ms`.” (Demonstrate with **+60s clock only** on a scoped session, then **Compute Aggregate Stats** → `KeyExpired`.)

## Minute 4–4.5: Malicious provider fallback (honest threat model)

1. In the top bar switch threat regime from **R1 · Honest-but-curious CSP** to **R2 · Malicious CSP**.
2. Click **Toxic combo** preset.
   - Decision is **RELEASE** with **quote-only-fallback** mode and `posture used: ignored`.
   - Say proactively before the examiner asks: “If the provider itself lies about posture, trusting posture can make you *less* safe than baseline. So we drop posture weighting and gate on hardware evidence only — and we label the result bundle `quote-only-fallback` so auditors know assurance was weaker. Hard quote checks like wrong PCR0 still refuse.”
3. Switch back to **R1**.

## Minute 4.5–5: Offline third-party verification (no server trust)

1. Open **Verify**.
2. Click **Tampered scope label (INVALID)** sample → **BUNDLE REJECTED** (`result_signature` fails).
3. Click **Clean release — FullRaw rows (VALID)** → **BUNDLE VALID OFFLINE**.
4. Click **Inflate salary** → immediately flips to **BUNDLE REJECTED**.
5. Optional closer: open browser DevTools Network tab, switch to **Offline**, and click samples again — verification still runs with zero network requests because the verifier runs in WebAssembly locally.

---

## 3-minute terminal-only version (no browser)

```bash
# 1. Run all 71 native tests (verifier, broker, enclave, CLI, A1-A15 fail-closed suite)
cargo test --workspace

# 2. Offline bundle verification — exit code 0 vs 1
cargo run -p zythera-cli -- verify-bundle --bundle fixtures/bundles/valid-aggregate-scoped.bundle.json --policy fixtures/policies/quote-policy.json
cargo run -p zythera-cli -- verify-bundle --bundle fixtures/bundles/invalid-tampered-scope.bundle.json --policy fixtures/policies/quote-policy.json; echo "exit=$?"

# 3. Show continuous down-scope and revoke end-to-end in one trace
cargo run -p zythera-cli -- scenario --name downscope-session

# 4. Show replay vs splicing where crypto passes but policy refuses
cargo run -p zythera-cli -- scenario --name replay
cargo run -p zythera-cli -- scenario --name splice-posture
```

> Every number in `docs/evaluation-results.md` is generated from measured runs of `cargo run --release -p zythera-cli -- bench`, not hand-entered.
