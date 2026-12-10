import React from 'react';
import { runSafely, useLab } from '../context';
import type { IamPrivilege, NetworkExposure } from '../types';
import { Card, Tag } from '../components/ui';
import { SecurityGraphSvg } from '../components/SecurityGraphSvg';

export function GraphAndThreatModel() {
  const { api, snap, setBanner, changeThreatModel, refresh } = useLab();
  const claims = snap.posture_claims_template;
  const isR1 = snap.threat_model === 'honest_but_curious_provider';

  const setPosture = (patch: Parameters<typeof api.setCustomPosture>[0]) => {
    runSafely(setBanner, () => {
      api.setCustomPosture(patch);
      refresh();
    });
  };

  return (
    <div>
      <div className="grid-2">
        <Card
          title="R1 · Honest-but-curious cloud provider"
          subtitle="Control plane reports posture honestly, but environment around enclave can be exploitable"
          className={isR1 ? 'active-card' : ''}
          accent={isR1 ? '#22c55e' : undefined}
          right={isR1 ? <span className="plain-tone tone-ok">Active regime</span> : undefined}
        >
          <p className="small muted" style={{ marginTop: 0 }}>
            Silicon/hardware quote root is trusted to report PCRs; control-plane posture is <strong>conditionally trusted</strong> when signed by the pinned posture root, fresh, and cryptographically bound to this enclave&apos;s <code>module_id</code> and <code>PCR3</code>.
          </p>
          <ul className="reasons-list">
            <li>Posture can <em>raise concern</em> (down-scope, defer, revoke) even when quote is valid.</li>
            <li>Forged posture signatures or cross-host splicing are rejected fail-closed.</li>
            <li>Posture is risk reduction, never proof of zero exploitability (zero-days, scanner blind spots).</li>
          </ul>
          <button type="button" className={`btn btn-sm ${isR1 ? 'btn-primary' : ''}`} onClick={() => changeThreatModel('honest_but_curious_provider')}>
            Use R1 regime
          </button>
        </Card>

        <Card
          title="R2 · Fully malicious provider (quote-only fallback)"
          subtitle="Cloud operator / control plane actively lies about environment posture"
          accent={!isR1 ? '#f59e0b' : undefined}
          right={!isR1 ? <span className="plain-tone tone-warn">Active regime</span> : undefined}
        >
          <p className="small muted" style={{ marginTop: 0 }}>
            When control plane is adversarial, posture tokens can be forged or suppressed to look clean. Trusting them would <em>worsen</em> security vs baseline. Broker explicitly drops posture weight and gates on enclave quote alone.
          </p>
          <ul className="reasons-list">
            <li>Even toxic or forged posture does not block release when TEE quote is clean — documented trade-off.</li>
            <li>Result bundles carry <code>trust_mode = quote-only-fallback</code> and <code>posture_used = false</code> inside KMS ciphertext — auditors can tell assurance dropped.</li>
            <li>Hard quote gates (chain, signature, nonce, timestamp, PCR0/TCB) stay strictly enforced.</li>
          </ul>
          <button type="button" className={`btn btn-sm ${!isR1 ? 'btn-primary' : ''}`} onClick={() => changeThreatModel('fully_malicious_provider')}>
            Use R2 regime
          </button>
        </Card>
      </div>

      <Card
        title="Live security graph (Wiz-style environment correlation)"
        subtitle={snap.graph.summary}
        right={
          <div className="btn-row">
            <div className="seg">
              {(['private', 'internal', 'public'] as NetworkExposure[]).map((ne) => (
                <button key={ne} type="button" className={claims.network_exposure === ne ? 'active' : ''} onClick={() => setPosture({ network_exposure: ne })}>{ne}</button>
              ))}
            </div>
            <div className="seg">
              {(
                [
                  ['least_priv', 'least_priv'],
                  ['broad', 'broad'],
                  ['admin', 'admin'],
                ] as [IamPrivilege, string][]
              ).map(([v, lbl]) => (
                <button key={v} type="button" className={claims.iam_privilege === v ? 'active' : ''} onClick={() => setPosture({ iam_privilege: v })}>{lbl}</button>
              ))}
            </div>
            <button
              type="button"
              className={`btn btn-sm ${claims.vulnerabilities.some((v) => v.kev) ? 'btn-danger' : ''}`}
              onClick={() => setPosture({ critical_kev_count: claims.vulnerabilities.some((v) => v.kev && v.cvss >= 9) ? 0 : 1 })}
            >
              {claims.vulnerabilities.some((v) => v.kev) ? 'Remove critical KEV' : 'Add critical KEV CVE'}
            </button>
          </div>
        }
      >
        <SecurityGraphSvg graph={snap.graph} />

        <div className="grid-2 mt-12">
          <div>
            <div className="section-kicker" style={{ marginTop: 0 }}>Correlated attack paths</div>
            {snap.graph.attack_paths.filter((p) => p.active).length === 0 ? (
              <div className="callout callout-ok small">No active toxic-combination or high-exposure attack path in current environment knobs.</div>
            ) : (
              snap.graph.attack_paths
                .filter((p) => p.active)
                .map((p) => (
                  <div key={p.id} className={`callout ${p.severity === 'critical' ? 'callout-danger' : 'callout-warn'} small mb-8`}>
                    <div className="flex justify-between items-center wrap gap-8 mb-8">
                      <strong>{p.name}</strong>
                      <span className={`plain-tone ${p.severity === 'critical' ? 'tone-revoke' : 'tone-warn'}`}>{p.severity === 'critical' ? 'Critical severity' : 'High severity'}</span>
                    </div>
                    <div className="flex wrap gap-8 mb-8">
                      {p.hops.map((h, i) => (
                        <React.Fragment key={`${h}-${i}`}>
                          {i > 0 && <span className="muted">→</span>}
                          <code className="tiny">{h}</code>
                        </React.Fragment>
                      ))}
                    </div>
                    <div className="tiny">{p.description}</div>
                  </div>
                ))
            )}
          </div>
          <div>
            <div className="section-kicker" style={{ marginTop: 0 }}>Why quote + posture fusion is not naive conjunction</div>
            <div className="callout small">
              <strong>Naive gate:</strong> <code>quote_ok && posture_score_ok</code> fails in two ways:
              <ol className="small" style={{ paddingLeft: 18, marginBottom: 0 }}>
                <li><strong>Cross-host splicing (A10):</strong> quote from host A is valid, clean posture from host B is valid. Both signatures pass! Defense: posture token&apos;s signed <code>(module_id, PCR3)</code> must equal quote&apos;s <code>module_id</code> and <code>PCR3</code>. Try the <code>splice-posture</code> preset in Live Threat Lab.</li>
                <li><strong>Binary all-or-nothing release:</strong> naive policy either exposes raw data in risky environments or kills all computation. Defense: <code>release-scoped</code> wraps an authenticated <code>AggregateOnly</code> key envelope with short TTL and early re-attestation.</li>
              </ol>
            </div>
          </div>
        </div>
      </Card>

      <div className="grid-2">
        <Card title="Adversary capabilities — in scope" subtitle="Threats this design explicitly defends against">
          <ul className="reasons-list">
            <li><strong>Host OS / hypervisor / runtime compromise:</strong> arbitrary memory read/write outside enclave, network interception, traffic replay, state rollback.</li>
            <li><strong>Co-tenant & misconfiguration paths:</strong> public security-group exposure, open management ports, over-privileged IAM roles on parent VM, known-exploited CVEs.</li>
            <li><strong>Evidence manipulation:</strong> quote replay, nonce self-selection, PCR tampering, forged posture tokens, stale posture replay, cross-host splicing, key recipient substitution, scope relabeling.</li>
            <li><strong>Host withholding revocation:</strong> dropping <code>revoke</code> messages or jamming re-attestation — bounded by enclave-local key TTL self-expiry.</li>
          </ul>
        </Card>
        <Card title="Explicitly out of scope (never claimed)" subtitle="Honest boundaries examiners respect">
          <ul className="reasons-list">
            <li><strong>Microarchitectural side channels:</strong> Spectre, SGX-Step page-fault timing, cache-timing extraction. Attestation and posture do not mitigate these; enclave software must use constant-time, data-oblivious coding.</li>
            <li><strong>Physical attacks:</strong> decapsulation, bus probing, cold-boot DRAM reads, voltage/clock glitching.</li>
            <li><strong>Denial of service:</strong> host can always refuse to deliver traffic or halt execution. We guarantee confidentiality fails closed, never uptime.</li>
            <li><strong>Reproducible build of a real EIF (C6) & software boundary:</strong> our prototype PCR0 pins explicit labels from deterministic simulator code; silicon memory isolation is only present on real Nitro hardware, not in our software simulator.</li>
          </ul>
        </Card>
      </div>

      <Card title="PCR roles used in the prototype" subtitle="Aligned with docs/low-level.md Step 1, with explicit verification roles">
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr><th>Register</th><th>Meaning in prototype</th><th>Policy role</th><th>Current value (short)</th></tr>
            </thead>
            <tbody>
              <tr>
                <td className="td-mono">PCR0</td>
                <td>Enclave image (EIF) measurement</td>
                <td>Exact pin — mismatch → <code>refuse</code> hard gate</td>
                <td className="td-mono">{snap.policy_view.current_enclave_pcr0_hex.slice(0, 24)}…</td>
              </tr>
              <tr>
                <td className="td-mono">PCR1</td>
                <td>Kernel / bootstrap measurement</td>
                <td>TCB floor — approved set OK; deprecated → <code>defer</code>/<code>revoke</code>; unknown → <code>refuse</code></td>
                <td className="td-mono">{snap.policy_view.current_enclave_pcr1_hex.slice(0, 24)}…</td>
              </tr>
              <tr>
                <td className="td-mono">PCR2</td>
                <td>Application / runtime config</td>
                <td>Optional exact pin (pinned in fixture policy)</td>
                <td className="td-mono">{snap.enclave.pcrs_hex['PCR2']?.slice(0, 24)}…</td>
              </tr>
              <tr>
                <td className="td-mono">PCR3</td>
                <td>Parent host IAM role measurement</td>
                <td>Cross-bound into posture token — mismatch with posture <code>pcr3</code> → <code>refuse</code></td>
                <td className="td-mono">{snap.enclave.pcrs_hex['PCR3']?.slice(0, 24)}…</td>
              </tr>
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
