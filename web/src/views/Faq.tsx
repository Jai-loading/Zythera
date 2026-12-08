import React, { useState } from 'react';
import { Card } from '../components/ui';

const FAQS = [
  {
    q: 'Isn’t this just Wiz / CSPM bolted onto KMS?',
    a: 'No. Wiz ranks environment risk but has zero notion of TEE attestation and implicitly trusts the provider control plane. Naively ANDing quote_ok && posture_ok also fails two attacks: cross-host posture splicing (clean host B’s authentic posture pasted onto host A’s quote) and binary all-or-nothing release. We cryptographically bind posture to quote’s module_id and PCR3 (host IAM role measurement), release an authenticated AggregateOnly key envelope in the middle band, and explicitly de-weight posture to quote-only fallback under R2 (fully malicious provider).',
  },
  {
    q: 'Why use a simulated Root CA instead of AWS Nitro hardware quotes?',
    a: 'We do not hold AWS’s NSM signing key and refuse to fake AWS hardware signatures. Arbitrary nonce challenges, modified PCRs, expired leaves and custom scenarios need a signing key we control, so we built a local 3-tier X.509 PKI (Root CA -> NSM Intermediate -> Module leaf). Everything above the root anchor is real production-format cryptography: CBOR Nitro payload, RFC 9052 COSE_Sign1 Sig_structure over raw wire slices, 96-byte ES384 r||s verification, X.509 DER chains with BasicConstraints/KeyUsage and expiry checks, ECDH P-384 + HKDF-SHA384 + AES-256-GCM. Verifier pins root fingerprint from config; roots in cabundle are never trusted.',
  },
  {
    q: 'What exactly is your novel contribution?',
    a: 'The method: composing a fresh hardware-rooted TEE quote with separately rooted, signed environment posture (cross-bound by module_id + host IAM role PCR3) into one continuous, five-way key-release decision — release, release-scoped (AggregateOnly scope envelope), defer, refuse, revoke — with explicit threat-model-conditioned degradation to quote-only fallback and differential hysteresis against false-positive flapping.',
  },
  {
    q: 'How does AggregateOnly actually stop raw rows if the enclave gets a DEK?',
    a: 'Scope is enforced in three layers: (1) scope + expiry + session + trust_mode sit INSIDE the AES-256-GCM authenticated envelope ciphertext — changing outer labels cannot alter them; (2) PCR0-pinned enclave code checks scope BEFORE decrypting rows for FullRows output and returns ScopeViolation without signing any result bundle; (3) the enclave’s signed result preimage binds scope, key_released_at_ms, issued_at_ms and result_digest under quote’s public_key, so a host cannot relabel an aggregate run into a raw-access run afterwards.',
  },
  {
    q: 'What if a hostile host drops revoke messages or jams re-attestation?',
    a: 'We do NOT rely on the host faithfully delivering revocation signals. Each key envelope has a short TTL bound into both AAD-verified ciphertext and local unseal timestamp. Enclave checks now_ms >= expires_at_ms locally and purges the key on use attempt. So a jamming host can at worst burn availability (DoS is out of scope by assumption), never extend key lifetime beyond the issued TTL.',
  },
  {
    q: 'How do you handle Keylime-style false positives (alert flapping)?',
    a: 'Following Ruffin et al. (DSN 2025) on Keylime false positives, we separate hard triggers from soft score degradations. Hard triggers (measurement/signature/nonce failure, cross-binding mismatch, toxic combination, known stale TCB on active session) revoke or defer immediately. Soft score drops below scoped_min (without toxic combo) use differential hysteresis: revoke_grace_ticks=2 of consecutive failing checks before revocation, during which no new key is issued. Sustained soft high risk still revokes on tick 2 — measured in our continuous-session table.',
  },
  {
    q: 'Why did you compare against TWO baselines instead of just a naive gate?',
    a: 'Beating only a naive launch-time gate (G0) is a strawman: AWS KMS recipient attestation and Trustee KBS already re-verify quotes and PCR conditions. So we also benchmark G1: strict per-request quote verification with nonce, timestamp freshness and TCB floor, just no posture and no stateful replay ledger. G1 achieves 50% hostile FullRaw block vs G0’s 25%, proving our baseline is serious. Thread-A broker achieves 100% on our labeled suite by adding what quote-only baselines structurally lack: environmental exploitability context, cross-binding against splicing, and stateful single-use nonce consumption.',
  },
  {
    q: 'What about side channels (Spectre, SGX-Step) or physical attacks?',
    a: 'Attestation does not prevent side channels. Our stated boundary is silicon vendor + defense-in-depth (constant-time crypto, data-oblivious access, short secret lifetimes). Physical decapsulation/cold-boot/fault injection and host denial-of-service are also explicitly out of scope — a host can always starve CPU or drop packets, which is why we protect confidentiality fail-closed rather than promising uptime.',
  },
];

export function Faq() {
  const [openIdx, setOpenIdx] = useState<number | null>(0);

  return (
    <div>
      <div className="grid-2">
        <Card title="Elevator pitch (examiner-ready)" subtitle="Straight from README — memorizable in 40 seconds">
          <blockquote className="callout callout-info" style={{ margin: 0, fontStyle: 'normal', fontSize: 13.5, lineHeight: 1.65 }}>
            “Confidential computing lets a sensitive job run inside a hardware enclave on someone else&apos;s cloud, and the enclave can prove its identity with a cryptographic quote. But that quote is a snapshot at launch and says nothing about whether the <em>environment around</em> the enclave — its network exposure, vulnerabilities, over-privileged roles — can be used to steal the data anyway. Meanwhile, cloud posture tools like Wiz rank that environmental risk but completely ignore attestation. My work fuses the two: a trust broker that only releases decryption keys when the enclave quote <em>and</em> the environment posture both pass policy, continuously and fail-closed. The contribution is the fusion method and the honest threat-model calibration for partially-trusted infrastructure.”
          </blockquote>
        </Card>

        <Card title="Gap statement (state verbatim)" subtitle="Positioning against Keylime, RATS, KBS and CNAPP">
          <blockquote className="callout callout-ok" style={{ margin: 0, fontSize: 13.5, lineHeight: 1.65 }}>
            “Confidential computing gives us a hardware-isolated enclave plus a point-in-time attestation quote. Continuous-attestation research protects a node&apos;s <em>own</em> integrity over time. Cloud posture tools (Wiz et al.) rank <em>environmental</em> risk but ignore attestation entirely. <strong>No existing work we identified in our preliminary screen fuses a TEE attestation quote with cross-bound cloud-security posture to make a dynamic, scope-aware, five-way key-release decision with explicit threat-model-conditioned posture de-weighting on infrastructure the data owner does not fully trust.</strong>”
          </blockquote>
          <p className="tiny muted mt-8">
            Novelty claim narrowed after preliminary screen — see <code>docs/novelty-notes.md</code> (Trustee KBS, Veraison EAR, KMS PCR condition keys and CPU+GPU composite binding are cited honestly as prior art). Not a professional patent search.
          </p>
        </Card>
      </div>

      <Card title="Examiner & recruiter Q&A" subtitle="Click questions to expand — answers calibrated to what is actually built and tested">
        {FAQS.map((f, i) => (
          <div key={f.q} className="faq-item">
            <div className="faq-q" onClick={() => setOpenIdx(openIdx === i ? null : i)}>
              <span>{f.q}</span>
              <span className="muted">{openIdx === i ? '−' : '+'}</span>
            </div>
            {openIdx === i && <div className="faq-a">{f.a}</div>}
          </div>
        ))}
      </Card>

      <div className="grid-2">
        <Card title="Verify & reproduce everything locally" subtitle="Commands that run the exact same Rust code you just used in browser">
          <div className="code-box" style={{ whiteSpace: 'pre-wrap' }}>
{`# 1. Full native test suite (71 tests incl. A1–A15 negative suite)
cargo test --workspace

# 2. Offline bundle verification from terminal (exit 0 / 1)
cargo run -p pc-cli -- verify-bundle \\
  --bundle fixtures/bundles/valid-aggregate-scoped.bundle.json \\
  --policy fixtures/policies/quote-policy.json

# 3. Scenario traces in terminal
cargo run -p pc-cli -- scenario --name downscope-session
cargo run -p pc-cli -- scenario --name splice-posture

# 4. Reproduce measured native benchmarks
cargo run --release -p pc-cli -- bench --iterations 300 \\
  --out eval/benchmarks.json --md-out docs/evaluation-results.md

# 5. Rebuild WASM bridge into web app (requires rustup + wasm-pack)
wasm-pack build --release --target web \\
  --out-dir web/src/wasm/pkg crates/wasm
# (also remove pkg/.gitignore so compiled .wasm is committed)

# 6. Build static showcase for Vercel / Netlify (Node 20+ only — prebuilt WASM committed!)
cd web && npm ci && npm run build`}
          </div>
        </Card>

        <Card title="Knowledge base & specs in repo" subtitle="docs/ is the living notebook — read in this order">
          <ul className="reasons-list">
            <li><a href="https://github.com/Jai-loading/private_compute/blob/main/docs/proposal.md" target="_blank" rel="noreferrer"><code>docs/proposal.md</code></a> — scoped method, milestones, C1–C7 mapping & honest limitations.</li>
            <li><a href="https://github.com/Jai-loading/private_compute/blob/main/docs/threat-model.md" target="_blank" rel="noreferrer"><code>docs/threat-model.md</code></a> — R1/R2 adversary regimes, attack table A1–A15, trust roots.</li>
            <li><a href="https://github.com/Jai-loading/private_compute/blob/main/docs/policy-spec.md" target="_blank" rel="noreferrer"><code>docs/policy-spec.md</code></a> — normative <code>policy-v1</code> score weights, thresholds 85/55, gates G1–G5.</li>
            <li><a href="https://github.com/Jai-loading/private_compute/blob/main/docs/low-level.md" target="_blank" rel="noreferrer"><code>docs/low-level.md</code></a> — byte-level COSE_Sign1 Sig_structure and protocol walkthrough.</li>
            <li><a href="https://github.com/Jai-loading/private_compute/blob/main/docs/negative-tests.md" target="_blank" rel="noreferrer"><code>docs/negative-tests.md</code></a> — A1–A15 mapped to exact Rust test names.</li>
            <li><a href="https://github.com/Jai-loading/private_compute/blob/main/docs/evaluation-results.md" target="_blank" rel="noreferrer"><code>docs/evaluation-results.md</code></a> — measured native latencies & three-gate detection results.</li>
            <li><a href="https://github.com/Jai-loading/private_compute/blob/main/docs/patent-sketch.md" target="_blank" rel="noreferrer"><code>docs/patent-sketch.md</code></a> — non-legal method claim sketch (12 claims).</li>
            <li><a href="https://github.com/Jai-loading/private_compute/blob/main/docs/novelty-notes.md" target="_blank" rel="noreferrer"><code>docs/novelty-notes.md</code></a> — preliminary novelty screen with queries & real sources.</li>
          </ul>
        </Card>
      </div>
    </div>
  );
}
