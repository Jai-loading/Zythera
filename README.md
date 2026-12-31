# Zythera — Living Project Doc & Progress Tracker

> Evolved from the original `ChipOath` design spec (Phase −1, README-only) into a scoped
> **degree major-project research build**. This repo is now the working notebook: decisions,
> explainers, assessed papers, and progress. Treat `docs/` as the knowledge base.

---

> **Quick links:** [Demo scripts (live & CLI)](docs/demo-script.md) · [Policy spec](docs/policy-spec.md) · [Negative-test matrix](docs/negative-tests.md) · [Measured benchmarks](docs/evaluation-results.md) · [Deploy to Vercel / Netlify](docs/deployment.md)

## 0. What this project is (one paragraph)

We are building a **context-aware continuous attestation layer** for confidential computing on
infrastructure the data owner does *not* trust. Today a hardware enclave (e.g. AWS Nitro) can
cryptographically prove *which code* is running on *genuine hardware* at launch — but that proof
is point-in-time and ignores whether the *environment around* the enclave is exploitable. We add a
**trust broker** that, on every key-release, demands *both* a fresh enclave attestation quote *and*
a posture attestation of the surrounding cloud environment, computes a composite trust score, and
releases (or scopes/defers/refuses) decryption keys accordingly. Outcome target: **a working
prototype + a research paper and/or patent**.

---

## 1. Chosen thread (decided 2026-10-21)

**Thread A — Context-aware continuous attestation** (fusing TEE quote + cloud posture for dynamic
key-release). Selected over B (portable verifier only), C (confidential ML), D (measurement
transparency log), E (side-channel tooling), F (key custody) because it is the most novel and
defensible, and it directly incorporates the user's Wiz/env-scanning idea *without* contradicting
the untrusted-provider threat model. See `docs/preexisting-tech.md §5` for the exact gap statement.

---

## 2. Elevator pitch (memorize this for the examiner)

> "Confidential computing lets a sensitive job run inside a hardware enclave on someone else's
> cloud, and the enclave can prove its identity with a cryptographic quote. But that quote is a
> snapshot at launch and says nothing about whether the *environment around* the enclave — its
> network exposure, vulnerabilities, over-privileged roles — can be used to steal the data anyway.
> Meanwhile, cloud posture tools like Wiz rank that environmental risk but completely ignore
> attestation. My work fuses the two: a trust broker that only releases decryption keys when the
> enclave quote *and* the environment posture both pass policy, continuously and fail-closed. The
> contribution is the fusion method and the honest threat-model calibration for partially-trusted
> infrastructure."

---

## 3. Explainer map (read in this order)

| Doc | Purpose | Read when… |
|---|---|---|
| [`docs/glossary.md`](docs/glossary.md) | Every term, plain-English, viva-ready | you need to explain any word |
| [`docs/preexisting-tech.md`](docs/preexisting-tech.md) | TEEs, attestation standards, Keylime, Wiz, the gap | positioning vs prior art |
| [`docs/low-level.md`](docs/low-level.md) | The actual protocol, byte-level, our addition | "how exactly does it work?" |
| [`docs/papers.md`](docs/papers.md) | Assessed papers + honest source-quality notes | writing the literature review |
| [`docs/proposal.md`](docs/proposal.md) | Scoped proposal: method, milestones, evaluation | understanding exact v0 build scope |
| [`docs/threat-model.md`](docs/threat-model.md) | Adversary regimes (R1/R2), trust roots, attack table A1–A15 | explaining what is trusted and why |
| [`docs/patent-sketch.md`](docs/patent-sketch.md) | Draft method/system/CRM claims + non-legal disclaimer | discussing patent option (not legal advice) |
| [`docs/negative-tests.md`](docs/negative-tests.md) | A1–A15 fail-closed test matrix mapped to test functions | proving negative behavior is tested, not assumed |
| [`docs/evaluation-results.md`](docs/evaluation-results.md) | Measured native latency & 3-gate detection results | reading empirical numbers for paper/viva |
| [`docs/novelty-notes.md`](docs/novelty-notes.md) | Preliminary novelty screen (queries, real sources, narrowed claim) | defending what is and is not novel |
| [`docs/policy-spec.md`](docs/policy-spec.md) | Normative `policy-v1` score weights, gates G1–G5, 5-decision matrix | exact broker rules & thresholds |

---

## 3b. Run the prototype today (no AWS account needed)

All core verification, broker policy and enclave scope logic are implemented in **pure Rust** and tested locally.
Quotes use a **local simulated Root CA** with real COSE/X.509/ES384 crypto — never claimed to be AWS-signed.

```bash
# 1. Run the full test suite (71 native tests across attest, trust-broker, dev-nsm, zythera-cli, zythera-wasm)
cargo test --workspace

# 2. Verify exported attestation bundles offline (third-party verifier, exit 0 = VALID, exit 1 = INVALID)
cargo run -p zythera-cli -- verify-bundle \
  --bundle fixtures/bundles/valid-aggregate-scoped.bundle.json \
  --policy fixtures/policies/quote-policy.json

cargo run -p zythera-cli -- verify-bundle \
  --bundle fixtures/bundles/invalid-tampered-scope.bundle.json \
  --policy fixtures/policies/quote-policy.json

# 3. Run end-to-end scenarios through the real broker + enclave
cargo run -p zythera-cli -- scenario --name clean
cargo run -p zythera-cli -- scenario --name downscope-session
cargo run -p zythera-cli -- scenario --name replay
cargo run -p zythera-cli -- scenario --name splice-posture
cargo run -p zythera-cli -- scenario --name quote-only-fallback

# 4. Regenerate the deterministic fixture corpus in fixtures/
cargo run -p zythera-cli -- fixtures --out fixtures
```

### Crate map (IETF RATS roles + original C1–C5 mapping)

| Crate | Original component | RATS role | Responsibility |
|---|---|---|---|
| `crates/attest` | C2 + C3 | Verifier (evidence appraisal) | Nitro CBOR payload & COSE_Sign1 ES384 verify, X.509 chain to pinned root, PCR/nonce/TCB checks, posture token verify, offline `AttestationBundle` verify |
| `crates/trust-broker` | C4 | Policy engine + relying-party key broker | `policy-v1` composite scoring & 5 decisions, single-use nonce ledger, continuous sessions (down-scope / grace-tick hysteresis / revoke), ECDH+HKDF+AES-GCM key envelope wrapping |
| `crates/dev-nsm` | C1 (simulated) + posture emitter | Simulator Attester & posture source | Local NSM Root CA & independent Posture Root CA PKIs, NSM quote issuance, signed posture emitter, simulated enclave runtime (`EnclaveInstance`) enforcing scope, key revisions & local TTL |
| `crates/cli` | C5 | Relying-party CLI | `zythera-cli` offline bundle verifier, scenario runner, deterministic fixture generator (`fixtures/`) |

## 3c. Interactive Trust Lab showcase (WASM + React — deployable to Vercel / Netlify)

The **same Rust verifier, trust broker and simulator** used in `zythera-cli` is compiled to WebAssembly (`crates/wasm`, `wasm-bindgen`) and runs **entirely inside the visitor's browser** — static site hosting only, zero backend needed.

![Live Threat Lab](docs/images/trust-lab-clean.png)

| Sealed Compute (AggregateOnly enforcement) | Offline Bundle Verifier |
|---|---|
| ![Sealed Compute](docs/images/sealed-compute-scoped.png) | ![Offline Verifier](docs/images/offline-verifier.png) |

Live Wiz-style security graph on toxic-combination knobs:

![Security Graph](docs/images/security-graph.png)

### Run locally (Node 20+ only — prebuilt WASM is committed)

```bash
cd web
npm ci
npm run dev        # Vite dev server
npm run build      # tsc --noEmit && vite build -> web/dist/ (static files)
npm run preview    # serves production build on http://localhost:4173
```

- Compiled WASM artifacts (`web/src/wasm/pkg/zythera_wasm_bg.wasm`, ~1.45 MB raw, ~556 KB gzip) are **committed** so Vercel/Netlify build containers only need Node.
- Rebuild WASM after Rust changes: `wasm-pack build --release --target web --out-dir web/src/wasm/pkg crates/wasm` and `rm -f web/src/wasm/pkg/.gitignore` (wasm-pack writes `*` into `.gitignore` by default).
- Five clean tabs in a **light glassmorphism** interface (frosted glass cards over a fixed pastel gradient canvas so scrolling text behind glass is properly blurred; plain typographic status labels, no pill tags): **Lab** (visual 5-step workflow strip, compact scenario launcher, collapsible environment knobs and evidence trace, continuous sessions), **Compute** (`AggregateOnly` vs `FullRaw`), **Verify** (drag/drop, paste, sample gallery, live tamper buttons), **Graph** (live Wiz-style security graph), **Results** (native measured benchmarks + live WASM benchmark). Presentation notes, FAQ, threat-model scope and PCR roles are tucked away at the hidden **`/viva`** subroute (discreet footer link), not in the main navigation.
- Browser E2E test script (drives real Chrome/Edge, 0 page errors asserted, captures screenshots): `node scripts/e2e-browser.mjs` (requires `playwright-core` installed or `PLAYWRIGHT_CORE_PATH`).

## 3d. Deploying the showcase to Vercel or Netlify

Full guide in [`docs/deployment.md`](docs/deployment.md). Both platforms are configured at the repo root:

| Target | Config files | How it works |
|---|---|---|
| **Netlify** | [`netlify.toml`](netlify.toml) | Root import auto-detects `base = "web"`, `npm ci && npm run build`, publish `dist`, Node 22, SPA redirects & WASM MIME headers |
| **Vercel** | [`vercel.json`](vercel.json) and [`web/vercel.json`](web/vercel.json) | Use Root Directory `.` (root config builds `web/dist`) **or** Root Directory `web` (uses `web/vercel.json`) — pick one |

Because compiled WASM is committed in `web/src/wasm/pkg/`, deployment builds require **Node 22 only** — no Rust toolchain on Vercel/Netlify, and no serverless functions or secrets (everything runs in the visitor's browser).

---

## 4. Decisions log

| Date | Decision | Rationale |
|---|---|---|
| 2026-08-31 | Original `ChipOath` spec written (design only, no code) | Problem framing |
| 2026-10-21 | Confirmed problem is real; uniqueness claim needs calibration vs Veraison/MarbleRun/Wiz | Honesty for thesis |
| 2026-10-21 | Added Wiz/env-scanning idea → reframed as continuous context-aware attestation (not "bolt Wiz on") | Avoids threat-model contradiction |
| 2026-10-21 | Chose Thread A as the degree project; scoped to trust broker + verifier + negative tests | Buildable on laptop, defensible |
| 2026-10-21 | Created glossary + preexisting-tech + low-level + papers docs | So user can explain to team/examiner |
| 2026-10-23 | Wrote scoped proposal (`docs/proposal.md`) & threat model (`docs/threat-model.md`) | Replace open-ended C1–C7 spec with buildable Thread-A milestones M1–M6 |
| 2026-10-23 | Simulator-only PKI with **real** crypto (COSE_Sign1 ES384, X.509 chains, ECDH/HKDF/AES-256-GCM), root trust pinned by fingerprint | No paid Nitro hardware or fake AWS signatures; arbitrary nonce/PCR/cert negative tests possible |
| 2026-10-23 | Cross-domain evidence binding: posture token must assert matching `module_id` + `pcr3` | Defeats splicing clean host B's posture onto compromised host A's valid quote (attack A10) |
| 2026-10-24 | Narrowed novelty claim after preliminary screen: dropped "novel key broker / composite attestation" (Trustee KBS & CPU+GPU binding pre-date us) | Found prior art in Trustee KBS/EAR, KMS PCR conditions, CPU+GPU evidence binding; kept cross-bound CSPM posture + scoped envelope + R2 de-weighting |
| 2026-10-27 | Rust workspace scaffolded (`attest` C2/C3, `dev-nsm` simulator); pure-Rust crypto (`p384` 0.14, `minicbor` 0.25, `x509-cert` 0.3, `x509-parser` 0.18); browser showcase via WebAssembly | Pure-Rust crates compile natively and to `wasm32-unknown-unknown` with no C compiler; same verifier runs on CLI and in browser for static Vercel/Netlify hosting |
| 2026-10-27 | On `x86_64-pc-windows-gnu` select `getrandom` `rdrand` CPU backend via `.cargo/config.toml` | Avoids `dlltool -> as` import-lib build on machines without MinGW binutils / MSVC |
| 2026-11-02 | Verifier (`crates/attest`) enforces root pinning by fingerprint + DER, `CA=false` on leaf, `CA=true` + `keyCertSign` on issuers, exact-byte COSE `Sig_structure`, strict trailing-byte checks | Defeats rogue roots in `cabundle`, cross-signed certs, header ambiguity and parser differentials (23 tests passing) |
| 2026-11-04 | Offline result bundles bind `(result_digest, job_id, session_id, nonce, scope, issued_at, expires_at)` under the quote's `public_key`; archive bundles verified at `issued_at_ms` | Prevents host from relabelling `AggregateOnly` runs as raw access; archived evidence stays verifiable after quote TTL ages out |
| 2026-11-06 | Fixed deterministic `FixtureWorld` seeds + synthetic payroll dataset (`dataset.rs`, `vectors.rs`) | Reproducible CBOR/COSE fixtures for CI, CLI vector export, and browser samples |
| 2026-11-13 | Normative `docs/policy-spec.md` (`policy-v1`): exact integer score penalties, G1–G5 hard gates, thresholds `85`/`55`, grace ticks `2` | Separate Ruffin-style transient false-positive soft degradations (hysteresis) from immediate revoke triggers (toxic combo, stale TCB, crypto failure) |
| 2026-11-13 | Session scope monotonicity: mid-session can down-scope `FullRaw -> AggregateOnly` on risk rise, but never auto-upgrade back without fresh initial request | Prevents transient scan recovery from silently re-granting raw data access on a long-lived session |
| 2026-11-20 | Stateful `TrustBroker`: broker-issued nonces burned atomically before appraisal; active sessions renew/down-scope/revoke; quote-only fallback keeps quote hard gates in R2 | Replaying a cryptographically valid quote is rejected by ledger (`quote_report.ok == true` but decision `refuse`); dependency graph stays `attest` <- `trust-broker` <- `dev-nsm` |
| 2026-11-23 | Enclave runtime binds `trust_mode`, `posture_used`, `scope`, `key_revision` **inside** KMS AEAD ciphertext; enclave enforces monotonic `key_revision` and local TTL self-expiry | Host cannot relabel `quote-only-fallback` or `AggregateOnly` in result bundles, cannot replay older higher-privilege envelopes after down-scope, cannot keep keys alive by dropping `revoke` |
| 2026-11-25 | `key_released_at_ms` added to signed result preimage and `AttestationBundle` | Offline verifier checks quote freshness at key-release time and compute time within `[key_released_at_ms, expires_at_ms)` — delayed compute during key TTL verifies cleanly |
| 2026-11-30 | Completed negative-test matrix A1–A15 + hostile-host boundary tests (`docs/negative-tests.md`) | 17 tests in dedicated fail-closed suite; every negative asserts `wrapped_key` is absent on refusal/defer/revoke |
| 2026-12-02 | Evaluation harness `zythera-cli bench`: 3 gates compared — G0 naive launch quote, G1 **strict quote-only** (nonce+TCB+timestamp, no posture), G2 Thread-A broker | Including strong G1 baseline avoids strawman comparison: G1 already blocks crypto/TCB attacks; G2 must prove value on environmental/splicing/replay attacks |
| 2026-12-04 | Measured release results committed (`eval/benchmarks.json`, `docs/evaluation-results.md`) | Broker gate mean **4.49 ms** (p95 **4.82 ms**); full attest→release→compute→offline-verify mean **9.25 ms** (p95 **9.61 ms**); policy logic alone **0.161 µs**; hostile FullRaw block rate **25% (G0) -> 50% (G1) -> 100% (G2)** with **0%** benign FullRaw false denial on 3 benign scenarios |
| 2026-12-07 | WASM bridge `crates/wasm` (`zythera-wasm`, `wasm-bindgen`): pure-Rust `LabWorld` + JSON string boundary | Same verifier + broker + simulator runs natively (CLI) and inside browser WebAssembly; 71 native tests + Node `.wasm` execution verified |
| 2026-12-07 | Bundle `result_json` consistency uses numeric semantic equality (`1945000` == `1945000.0`) | Real bug found by Node WASM roundtrip test: JS `JSON.stringify` drops `.0` on integral floats; semantic numeric comparison accepts JS-formatted bundles while still rejecting value tampering |
| 2026-12-08 | Showcase frontend: Vite + React + TypeScript SPA loading `zythera-wasm` (`--target web`) in browser | Pure static build (`web/dist/`) deployable to Vercel or Netlify with zero serverless functions; offline bundle verification runs client-side so privacy story is literal |
| 2026-12-08 | Committed prebuilt WASM into `web/src/wasm/pkg/` (after removing wasm-pack `*` `.gitignore`) | Deploy build needs Node 20+ only (no rustup/wasm-pack on Vercel/Netlify); `assetsInlineLimit: 0` keeps `.wasm` as cacheable binary asset |
| 2026-12-08 | Verified production build in headless Chrome via `scripts/e2e-browser.mjs` (not just Node WASM tests) | All 6 tabs exercised via real clicks, cross-tab bundle handoff, ScopeViolation + AggregateOnly flow, JS tamper rejection, live WASM benchmark — `pageErrors=0`, `consoleErrors=0`; screenshots committed |
| 2026-12-09 | Static-only Vercel/Netlify configs (`netlify.toml`, root + `web/vercel.json`), Node 22 pinned via `engines` and `NODE_VERSION` | Committed WASM + static `web/dist` means zero serverless cold starts or CORS issues; simple `/(.*)` rewrite uses Vercel filesystem-first precedence |
| 2026-12-09 | Committed `scripts/smoke-wasm.mjs` (pure Node built-ins, 44 assertions) and `npm run test:wasm` / root `package.json` scripts | CI tests the committed `.wasm` binary in Node without installing Rust or npm packages; verified locally all 44 assertions pass |
| 2026-12-10 | Showcase UI switched to **light glassmorphism** theme (frosted glass cards over pastel mesh gradient); pill tags/chips removed in favor of plain typographic status text | Requested UI direction: lighter theme, glass surfaces, no label-chip clutter (`expect PASS` tags, header tag pill, reason-code chips replaced with clean text) |
| 2026-12-10 | Browser screenshot QA pass via `ViewImage` on light theme build | Caught and fixed three real UI issues not visible in build tests: scroll position persisted across tab switches causing sticky header overlap (`scrollTo(0,0)` on tab change), `.slice(11)` time formatting printing `'C'`, cramped status spacing |
| 2026-12-10 | M1–M6 complete (71 native tests, 44 WASM smoke assertions, full Chrome E2E with 0 page/console errors) | Left for user after review: push `main` to GitHub and run first cloud deployment on Vercel or Netlify (not executed by agent) |
| 2026-12-31 | UI readability redesign: visual 5-step workflow strip, compact scenario launcher, progressive disclosure (collapsed knobs/trace/tables), 5 short tabs, reference material moved to hidden `/viva` subroute | Fixed scroll-time glass blur (replaced `background-attachment: fixed` with fixed `::before` gradient layer and raised frosted opacity/blur); narrower container and larger type for readable hierarchy; verified in Chrome E2E incl. `/viva` |

---

## 5. Progress tracker

| # | Work item | Status | Owner | Notes |
|---|---|---|---|---|
| 1 | Research TEE & attestation fundamentals | ✅ done | — | SGX/TDX/SEV/Nitro, RATS, COSE_Sign1 |
| 2 | Research continuous attestation & posture | ✅ done | — | Keylime, Wiz, 5G VNF paper |
| 3 | Read & assess research papers | ✅ done | — | 11 sources in `docs/papers.md` |
| 4 | Write glossary + explainers | ✅ done | — | 4 docs under `docs/` |
| 5 | **Write project proposal / scope doc** | ✅ done | — | `docs/proposal.md` + `docs/threat-model.md` |
| 6 | Draft patent-claim sketch (method claims) | ✅ done | — | `docs/patent-sketch.md` (12 draft claims; non-legal sketch) |
| 7 | Scaffold verifier (Rust) + Nitro doc parser | ✅ done | — | `crates/attest`: X.509 chain, COSE ES384, PCR/nonce/TCB checks, posture verify, offline bundle verify |
| 8 | Implement trust broker + posture signal | ✅ done | — | `crates/trust-broker` + `dev-nsm` emitter: 5 decisions, 41 tests green |
| 9 | Negative-test suite (fail-closed) | ✅ done | — | `negative_fail_closed_suite.rs` (A1–A15 + 2 hostile-host cases) — 67 tests passing total; `docs/negative-tests.md` |
| 10 | Evaluation: latency + detection benchmarks | ✅ done | — | `eval/benchmarks.json` + `docs/evaluation-results.md`: 300-iter release timings + 3-gate comparison (G0/G1/G2) |
| 11 | Novelty / patent search confirmation | 🟡 preliminary done | — | `docs/novelty-notes.md`; full patent-DB search still open |
| 12 | **Operator console / Trust Lab showcase (Phase 7 UI)** | ✅ done | — | `web/` light glassmorphism WASM + React app; 6 tabs verified in Chrome (`scripts/e2e-browser.mjs`); `scripts/smoke-wasm.mjs` (44 assertions) green |

---

## 6. Open questions (to resolve with advisor)

1. **Degree level?** BSc / MSc / PhD changes scope & originality bar.
2. **Timeline & cloud budget?** Real Nitro enclaves need paid EC2; prototype can be laptop-only.
3. **Patent vs paper vs both?** Patent needs a novelty search + method claims; not a lawyer here.
4. **Measurement granularity** (exact PCR pin vs signer+SVN pin) — operational trade-off.
5. ~~**Posture source in prototype**~~ — **resolved for prototype:** local signed posture emitter (`crates/dev-nsm/src/posture.rs`) with an independent Posture Root CA; real Wiz API left as optional future integration.

---

## 7. Explaining to your team & examiner — FAQ

**Q: Isn't this just Wiz?**<br>
A: No. Wiz ranks *environment* risk but has zero notion of TEE attestation, and it trusts the
provider's control plane. We fuse Wiz-style posture *with* an enclave quote into one key-release
decision, and we scope the posture signal honestly for a partially-trusted provider.

**Q: Why not just use the enclave and ignore the environment?**<br>
A: The quote is a snapshot at launch. If a critical, network-exposed vulnerability later opens a
path to the enclave's memory, the static quote is blind. Continuous, context-aware gating catches that.

**Q: What exactly is your novel contribution?**<br>
A: The *method* — composing a TEE attestation quote with surrounding cloud-security posture into a
single dynamic, fail-closed key-release decision on untrusted infrastructure, with an explicit
degradation path when the provider is fully malicious.

**Q: What about side channels (Spectre, SGX-Step)?**<br>
A: Attestation does not prevent them; that is a known, stated limitation. Our trust boundary is the
silicon vendor + defense-in-depth (constant-time code, data-oblivious access). This is the current
state of the art, not a solved problem, and we say so.

**Q: What if the cloud provider is fully malicious?**<br>
A: Then the posture channel (which rides the provider's control plane) is untrustworthy, so we
explicitly fall back to quote-only attestation. Stating this is a strength, not a weakness.

**Q: How do you prove it works?**<br>
A: A negative-test suite where replayed quotes, wrong measurements, stale TCB, and toxic-combo
posture *all* fail closed, plus latency benchmarks and a comparison against a naive single-quote gate.

---

## 8. Next step

All Thread-A v0 milestones (M1–M6, README items 5–10 plus Phase 7 operator console) are implemented, tested and
documented locally (71 native tests passing, 44 WASM smoke assertions passing, browser E2E passing with zero errors).

Ready when you are — intentionally **not** done by the agent yet:
1. **Review locally and push to GitHub:** inspect `git log --graph` (commits dated 2026-10-23 through 2026-12-10, local `--no-ff`
   merges), then `git push origin main`. Nothing has been pushed.
2. **Deploy the showcase to Vercel or Netlify:** follow [`docs/deployment.md`](docs/deployment.md) (both configs committed,
   Node 22 only required at build time). Cloud deployment has not been run yet.
3. **Advisory / research next steps (outside code):** finish patent-DB novelty search in `docs/novelty-notes.md` before any
   public filing/paper if pursuing patent rights, and confirm open advisor questions in §6.
