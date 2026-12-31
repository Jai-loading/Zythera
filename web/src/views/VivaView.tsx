import React, { useState } from 'react';

const FAQS = [
  {
    q: 'Isn’t this just Wiz / CSPM bolted onto KMS?',
    a: 'No. Wiz ranks environment risk but has zero notion of TEE attestation and implicitly trusts the provider control plane. Naively ANDing quote_ok && posture_ok also fails two attacks: cross-host posture splicing (clean host B’s authentic posture pasted onto host A’s quote) and binary all-or-nothing release. We cryptographically bind posture to quote’s module_id and PCR3 (host IAM role measurement), release an authenticated AggregateOnly key envelope in the middle band, and explicitly de-weight posture to quote-only fallback under R2 (fully malicious provider).',
  },
  {
    q: 'Why use a simulated Root CA instead of AWS Nitro hardware quotes?',
    a: 'We do not hold AWS’s NSM signing key and refuse to fake AWS hardware signatures. Arbitrary nonce challenges, modified PCRs, expired leaves and custom scenarios need a signing key we control, so we built a local 3-tier X.509 PKI (Root CA → NSM Intermediate → Module leaf). Everything above the root anchor is real production-format cryptography: CBOR Nitro payload, RFC 9052 COSE_Sign1 Sig_structure over raw wire slices, 96-byte ES384 r||s verification, X.509 DER chains with BasicConstraints/KeyUsage and expiry checks, ECDH P-384 + HKDF-SHA384 + AES-256-GCM. Verifier pins root fingerprint from config; roots in cabundle are never trusted.',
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
    a: 'We do NOT rely on the host faithfully delivering revocation signals. Each key envelope has a short TTL bound into both AAD-verified ciphertext and local unseal timestamp. Enclave checks now_ms >= expires_at_ms locally and purges the key on use attempt. So a jamming host can at worst burn availability (DoS is out of scope), never extend key lifetime beyond the issued TTL.',
  },
  {
    q: 'How do you handle Keylime-style false positives (alert flapping)?',
    a: 'Following Ruffin et al. (DSN 2025) on Keylime false positives, we separate hard triggers from soft score degradations. Hard triggers (measurement/signature/nonce failure, cross-binding mismatch, toxic combination, known stale TCB on active session) revoke or defer immediately. Soft score drops below scoped_min (without toxic combo) use differential hysteresis: revoke_grace_ticks=2 of consecutive failing checks before revocation, during which no new key is issued. Sustained soft high risk still revokes on tick 2.',
  },
  {
    q: 'Why did you compare against TWO baselines instead of just a naive gate?',
    a: 'Beating only a naive launch-time gate (G0) is a strawman: AWS KMS recipient attestation and Trustee KBS already re-verify quotes and PCR conditions. So we also benchmark G1: strict per-request quote verification with nonce, timestamp freshness and TCB floor, just no posture and no stateful replay ledger. G1 achieves 50% hostile FullRaw block vs G0’s 25%. Thread-A broker achieves 100% on our labeled suite by adding environmental exploitability context, cross-binding against splicing, and stateful single-use nonce consumption.',
  },
  {
    q: 'What about side channels (Spectre, SGX-Step) or physical attacks?',
    a: 'Attestation does not prevent side channels. Our stated boundary is silicon vendor + defense-in-depth (constant-time crypto, data-oblivious access, short secret lifetimes). Physical decapsulation/cold-boot/fault injection and host denial-of-service are also explicitly out of scope — a host can always starve CPU or drop packets, which is why we protect confidentiality fail-closed rather than promising uptime.',
  },
];

export function VivaView({ onBack }: { onBack: () => void }) {
  const [openIdx, setOpenIdx] = useState<number | null>(0);

  return (
    <div className="viva-page">
      <div className="viva-head">
        <button type="button" className="btn btn-sm" onClick={onBack}>← Back to lab</button>
        <span className="muted tiny">Presentation notes & reference · /viva</span>
      </div>

      <section className="card">
        <header className="card-head"><h3 className="card-title">Elevator pitch</h3><span className="muted tiny">40 seconds</span></header>
        <div className="card-body">
          <p className="viva-prose" style={{ margin: 0 }}>
            “Confidential computing lets a sensitive job run inside a hardware enclave on someone else&apos;s cloud, and the enclave can prove its identity with a cryptographic quote. But that quote is a snapshot at launch and says nothing about whether the <em>environment around</em> the enclave — its network exposure, vulnerabilities, over-privileged roles — can be used to steal the data anyway. Meanwhile, cloud posture tools like Wiz rank that environmental risk but completely ignore attestation. My work fuses the two: a trust broker that only releases decryption keys when the enclave quote <em>and</em> the environment posture both pass policy, continuously and fail-closed. The contribution is the fusion method and the honest threat-model calibration for partially-trusted infrastructure.”
          </p>
        </div>
      </section>

      <section className="card">
        <header className="card-head"><h3 className="card-title">Gap we fill</h3><span className="muted tiny">Positioning</span></header>
        <div className="card-body">
          <p className="viva-prose" style={{ margin: 0 }}>
            “Confidential computing gives us a hardware-isolated enclave plus a point-in-time attestation quote. Continuous-attestation research protects a node&apos;s <em>own</em> integrity over time. Cloud posture tools (Wiz et al.) rank <em>environmental</em> risk but ignore attestation entirely. <strong>No existing work we identified in our preliminary screen fuses a TEE attestation quote with cross-bound cloud-security posture to make a dynamic, scope-aware, five-way key-release decision with explicit threat-model-conditioned posture de-weighting on infrastructure the data owner does not fully trust.</strong>”
          </p>
          <p className="tiny muted mt-8">Narrowed after preliminary novelty screen — see <code>docs/novelty-notes.md</code> (Trustee KBS, Veraison EAR, KMS PCR condition keys and CPU+GPU composite binding cited honestly as prior art). Not a professional patent search.</p>
        </div>
      </section>

      <section className="card">
        <header className="card-head"><h3 className="card-title">Adversary boundaries</h3><span className="muted tiny">In scope vs out of scope</span></header>
        <div className="card-body detail-cols">
          <div>
            <div className="section-kicker">In scope</div>
            <ul className="reasons-list">
              <li><strong>Host OS / hypervisor compromise:</strong> arbitrary memory reads/writes outside enclave, network interception, traffic replay, state rollback.</li>
              <li><strong>Co-tenant & misconfiguration paths:</strong> public security groups, open management ports, over-privileged IAM roles, known-exploited CVEs.</li>
              <li><strong>Evidence manipulation:</strong> quote replay, nonce self-selection, PCR tampering, forged posture, stale posture, cross-host splicing, key substitution, scope relabeling.</li>
              <li><strong>Host withholding revocation:</strong> dropping revoke messages or jamming re-attestation — bounded by local key TTL self-expiry.</li>
            </ul>
          </div>
          <div>
            <div className="section-kicker">Out of scope (never claimed)</div>
            <ul className="reasons-list">
              <li><strong>Microarchitectural side channels:</strong> Spectre, SGX-Step page-fault timing, cache timing. Attestation does not mitigate these; enclave software must use constant-time, data-oblivious coding.</li>
              <li><strong>Physical attacks:</strong> decapsulation, bus probing, cold-boot DRAM reads, voltage/clock glitching.</li>
              <li><strong>Denial of service:</strong> host can always halt execution or drop traffic. We guarantee confidentiality fails closed, never uptime.</li>
              <li><strong>Real AWS hardware EIF (C6) & silicon isolation:</strong> prototype PCR0 pins explicit labels from deterministic simulator code; silicon memory isolation only exists on real Nitro hardware.</li>
            </ul>
          </div>
        </div>
      </section>

      <section className="card">
        <header className="card-head"><h3 className="card-title">PCR roles</h3><span className="muted tiny">Aligned with docs/low-level.md</span></header>
        <div className="card-body">
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Register</th><th>Meaning</th><th>Policy role</th></tr></thead>
              <tbody>
                <tr><td className="td-mono">PCR0</td><td>Enclave image (EIF) measurement</td><td>Exact pin — mismatch → <code>refuse</code></td></tr>
                <tr><td className="td-mono">PCR1</td><td>Kernel / bootstrap measurement</td><td>TCB floor — approved OK; deprecated → <code>defer</code>/<code>revoke</code>; unknown → <code>refuse</code></td></tr>
                <tr><td className="td-mono">PCR2</td><td>Application / runtime config</td><td>Optional exact pin (pinned in fixture policy)</td></tr>
                <tr><td className="td-mono">PCR3</td><td>Parent host IAM role measurement</td><td>Cross-bound into posture token — mismatch → <code>refuse</code></td></tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <section className="card">
        <header className="card-head"><h3 className="card-title">Examiner & recruiter Q&A</h3><span className="muted tiny">Click to expand</span></header>
        <div className="card-body">
          {FAQS.map((f, i) => (
            <div key={f.q} className="faq-item">
              <div className="faq-q" onClick={() => setOpenIdx(openIdx === i ? null : i)}>
                <span>{f.q}</span><span className="muted">{openIdx === i ? '−' : '+'}</span>
              </div>
              {openIdx === i && <div className="faq-a">{f.a}</div>}
            </div>
          ))}
        </div>
      </section>

      <div className="grid-2">
        <section className="card">
          <header className="card-head"><h3 className="card-title">Verify locally</h3><span className="muted tiny">Same Rust code as this browser</span></header>
          <div className="card-body">
            <div className="code-box" style={{ whiteSpace: 'pre-wrap' }}>
{`cargo test --workspace
cargo run -p zythera-cli -- verify-bundle \\
  --bundle fixtures/bundles/valid-aggregate-scoped.bundle.json \\
  --policy fixtures/policies/quote-policy.json
cargo run -p zythera-cli -- scenario --name downscope-session
cargo run --release -p zythera-cli -- bench --iterations 300 \\
  --out eval/benchmarks.json --md-out docs/evaluation-results.md
node scripts/smoke-wasm.mjs`}
            </div>
          </div>
        </section>
        <section className="card">
          <header className="card-head"><h3 className="card-title">Docs in repo</h3><span className="muted tiny">Read in this order</span></header>
          <div className="card-body">
            <ul className="reasons-list">
              {[
                ['docs/demo-script.md', '5-minute live + 3-minute CLI demo walkthrough'],
                ['docs/proposal.md', 'Scoped method, milestones C1–C7, limitations'],
                ['docs/threat-model.md', 'R1/R2 regimes, attack table A1–A15'],
                ['docs/policy-spec.md', 'Normative policy-v1 score weights & thresholds 85/55'],
                ['docs/low-level.md', 'Byte-level COSE_Sign1 Sig_structure walkthrough'],
                ['docs/negative-tests.md', 'A1–A15 mapped to Rust test functions'],
                ['docs/evaluation-results.md', 'Measured latency & three-gate results'],
                ['docs/deployment.md', 'Vercel & Netlify deployment guide'],
              ].map(([path, desc]) => (
                <li key={path}>
                  <a href={`https://github.com/Jai-loading/Zythera/blob/main/${path}`} target="_blank" rel="noreferrer"><code>{path}</code></a> — {desc}
                </li>
              ))}
            </ul>
          </div>
        </section>
      </div>
    </div>
  );
}
