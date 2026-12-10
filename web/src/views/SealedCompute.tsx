import React, { useEffect, useState } from 'react';
import { runSafely, useLab } from '../context';
import type { ComputeAttemptResult } from '../types';
import { Card, DecisionBadge, HexBlock, ScopeBadge, Tag } from '../components/ui';
import { downloadJson } from '../wasm/bridge';
import { formatClockTime, formatDec, formatInt, shortHex } from '../utils/format';

interface RowLike {
  employee_id: string;
  employee_name: string;
  department: string;
  region: string;
  base_salary: number;
  bonus: number;
  tax_id_last4: string;
}

export function SealedCompute() {
  const { api, snap, setBanner, openInVerifier, applyActionResult, refresh } = useLab();
  const [selectedSid, setSelectedSid] = useState<string>(snap.focus_session_id ?? '');
  const [last, setLast] = useState<ComputeAttemptResult | null>(null);

  useEffect(() => {
    if (snap.focus_session_id) setSelectedSid(snap.focus_session_id);
  }, [snap.focus_session_id]);

  const activeIds = snap.active_sessions.map((s) => s.session_id);
  const sessionOptions = Array.from(new Set([...activeIds, ...snap.enclave.held_keys.map((k) => k.session_id)].filter(Boolean)));
  const effectiveSid = selectedSid && sessionOptions.includes(selectedSid) ? selectedSid : sessionOptions[0] ?? '';

  const runOp = (op: 'full' | 'agg') => {
    runSafely(setBanner, () => {
      const r = api.compute(op, effectiveSid || null);
      setLast(r);
      refresh();
      if (!r.ok && r.error_kind === 'ScopeViolation') {
        setBanner({ kind: 'warn', text: 'Enclave blocked raw-row computation: key envelope granted AggregateOnly scope. This is Thread A working as designed.' });
      }
    });
  };

  const giveCleanKey = () => {
    runSafely(setBanner, () => {
      api.applyPreset('clean');
      const r = api.requestKey(null);
      applyActionResult(r, 'Clean posture: released FullRaw key envelope to enclave.', 'ok');
    });
  };

  const giveScopedKey = () => {
    runSafely(setBanner, () => {
      api.applyPreset('public-ip');
      const r = api.requestKey(null);
      applyActionResult(r, 'Public IP exposure: released AggregateOnly scoped key envelope to enclave.', 'info');
    });
  };

  const bundleJsonFor = (r: ComputeAttemptResult | null): string | null => {
    if (!r || !r.log_id || !r.bundle) return null;
    return api.getBundleByLog(r.log_id) ?? JSON.stringify(r.bundle, null, 2);
  };

  const bundle = last?.bundle ?? null;
  const agg = (bundle?.result_json?.aggregates ?? null) as null | {
    record_count: number;
    mean_base_salary: number;
    mean_bonus: number;
    mean_total_comp: number;
    min_base_salary: number;
    max_base_salary: number;
    by_department: Record<string, { count: number; mean_base_salary: number; mean_total_comp: number }>;
  };
  const rows = (bundle?.result_json?.rows ?? null) as RowLike[] | null;

  return (
    <div>
      <Card
        title="Sealed compute — data-in-use with scoped keys"
        subtitle="Demonstrates what release-scoped (AggregateOnly) actually means in practice on a synthetic payroll dataset"
        right={
          <div className="btn-row">
            <button type="button" className="btn btn-sm btn-primary" onClick={giveCleanKey}>Give clean FullRaw key</button>
            <button type="button" className="btn btn-sm" onClick={giveScopedKey}>Give AggregateOnly scoped key</button>
          </div>
        }
      >
        <div className="grid-4">
          <div className="callout small"><strong>1 · Client / Vault</strong><br />Payroll dataset encrypted with AES-256-GCM under KMS-held DEK. Only ciphertext sits outside.</div>
          <div className="callout small"><strong>2 · Enclave attests</strong><br />Ephemeral P-384 key generated inside enclave; NSM signs quote certifying that public_key + PCRs.</div>
          <div className="callout small"><strong>3 · Broker gates</strong><br />Broker fuses quote + bound posture. On release/release-scoped wraps DEK envelope via ECDH to enclave pubkey only.</div>
          <div className="callout small"><strong>4 · Scoped compute</strong><br />Enclave unseals DEK, enforces inner scope BEFORE decrypting for raw export, signs result bundle.</div>
        </div>

        <div className="btn-row mt-12 items-center">
          <label className="small muted" htmlFor="session-select">Target enclave session:</label>
          <select id="session-select" className="select-input" style={{ width: 'auto', minWidth: 240 }} value={effectiveSid} onChange={(e) => setSelectedSid(e.target.value)}>
            {sessionOptions.length === 0 && <option value="">(no sessions — issue a key first)</option>}
            {sessionOptions.map((id) => (
              <option key={id} value={id}>
                {id} {id === snap.focus_session_id ? '(focus)' : ''}
              </option>
            ))}
          </select>
          <button type="button" className="btn btn-primary" onClick={() => runOp('agg')}>Compute Aggregate Stats</button>
          <button type="button" className="btn btn-danger" onClick={() => runOp('full')}>Decrypt & Export Raw Rows</button>
        </div>
      </Card>

      <div className="compute-layout">
        <div>
          <Card title="Untrusted host view (outside enclave)" subtitle="All a curious/compromised host or hypervisor ever possesses">
            <HexBlock label="Encrypted payroll dataset in vault (IV || AES-256-GCM ciphertext + tag)" hex={snap.vault.ciphertext_hex_full} previewLen={160} />
            <p className="tiny muted">
              Ciphertext total size: <strong>{formatInt(snap.vault.ciphertext_bytes)} bytes</strong> · {snap.vault.dataset_rows} synthetic rows inside (employee names, salaries, bonuses, tax IDs).
            </p>
            <div className="callout callout-info small mt-12">
              Without an unsealed key envelope, the host cannot read salaries. If broker returns <code>defer</code> / <code>refuse</code> / <code>revoke</code>, enclave receives no key material for the session.
            </div>

            <div className="section-kicker">Keys currently resident inside enclave</div>
            {snap.enclave.held_keys.length === 0 ? (
              <p className="muted small">No DEKs currently unsealed inside the enclave.</p>
            ) : (
              snap.enclave.held_keys.map((k) => (
                <div key={k.session_id} className={`callout small mb-8${k.session_id === effectiveSid ? ' callout-info' : ''}`}>
                  <div className="flex justify-between items-center">
                    <span className="td-mono">{k.session_id}</span>
                    <ScopeBadge scope={k.scope} />
                  </div>
                  <div className="tiny muted mt-8">
                    key_revision={k.key_revision} · TTL left {formatDec(Math.max(0, (k.expires_at_ms - snap.now_ms) / 1000), 1)}s · trust_mode={k.trust_mode}
                  </div>
                </div>
              ))
            )}
          </Card>

          <Card title="Recent compute attempts" subtitle="Includes enclave-side denials (ScopeViolation, KeyExpired, NoKeyForSession)">
            {snap.compute_log.length === 0 ? (
              <p className="muted small">No compute attempts yet — run Aggregate Stats or Export Raw Rows above.</p>
            ) : (
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Session</th>
                      <th>Op</th>
                      <th>Outcome</th>
                      <th>Bundle</th>
                    </tr>
                  </thead>
                  <tbody>
                    {snap.compute_log.map((c) => (
                      <tr key={c.id}>
                        <td className="td-mono">{formatClockTime(c.at_ms).slice(0, 8)}</td>
                        <td className="td-mono">{c.session_id}</td>
                        <td className="td-mono">{c.operation === 'FullRows' ? 'FullRows' : 'Agg'}</td>
                        <td>
                          <Tag tone={c.ok ? 'ok' : 'danger'}>{c.error_kind ?? 'OK'}</Tag>
                        </td>
                        <td>
                          {c.has_bundle && (
                            <button
                              type="button"
                              className="link-btn"
                              onClick={() => {
                                const s = api.getBundleByLog(c.id);
                                if (s) openInVerifier(s, `Compute attempt ${c.id}`);
                              }}
                            >
                              verify
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </div>

        <div>
          <Card
            title="Enclave computation result"
            subtitle={last ? `${last.operation} on ${effectiveSid} · ${formatClockTime(last.snapshot.now_ms)}` : 'Run one of the two compute buttons above'}
            right={last?.ok ? <span className="plain-tone tone-ok">Computed inside enclave</span> : last ? <span className="plain-tone tone-danger">Blocked in enclave</span> : undefined}
          >
            {!last && (
              <div className="callout callout-info small">
                Try this 3-step story:
                <ol style={{ marginBottom: 0, paddingLeft: 18 }}>
                  <li>Click <strong>Give AggregateOnly scoped key</strong> (or run <code>public-ip</code> in Threat Lab), then click <strong>Decrypt &amp; Export Raw Rows</strong> → see <code>ScopeViolation</code> (no raw rows emitted).</li>
                  <li>Click <strong>Compute Aggregate Stats</strong> on that same scoped session → aggregates succeed and are signed!</li>
                  <li>Click <strong>Give clean FullRaw key</strong> → <strong>Decrypt &amp; Export Raw Rows</strong> now decrypts all 12 records and produces a verifiable bundle.</li>
                </ol>
              </div>
            )}

            {last && !last.ok && (
              <div className="callout callout-danger">
                <div className="flex items-center gap-8 wrap mb-8">
                  <Tag tone="danger">{last.error_kind}</Tag>
                  <strong>{last.ok ? '' : 'Computation blocked inside enclave — no result bundle signed'}</strong>
                </div>
                <p className="mb-8">{last.message}</p>
                {last.error_kind === 'ScopeViolation' && (
                  <p className="tiny muted" style={{ marginBottom: 0 }}>
                    Why this matters: a binary “release key” gate would have had to choose between denying all useful work and exposing raw salaries. Thread-A releases an <code>AggregateOnly</code> key whose envelope scope is authenticated by AES-GCM and enforced by PCR0-pinned enclave code.
                  </p>
                )}
                {last.error_kind === 'KeyExpired' && (
                  <p className="tiny muted" style={{ marginBottom: 0 }}>
                    Even if the host blocked re-attestation and dropped revoke signals, keys self-expire at <code>expires_at_ms</code>. Advance time less and run a fresh request/re-attestation to get a new key.
                  </p>
                )}
              </div>
            )}

            {last?.ok && bundle && agg && (
              <div>
                <div className="stat-tiles">
                  <div className="stat-tile">
                    <div className="stat-tile-val">{agg.record_count}</div>
                    <div className="stat-tile-lbl">record count</div>
                  </div>
                  <div className="stat-tile">
                    <div className="stat-tile-val">{formatDec(agg.mean_base_salary)}</div>
                    <div className="stat-tile-lbl">mean base salary</div>
                  </div>
                  <div className="stat-tile">
                    <div className="stat-tile-val">{formatDec(agg.mean_total_comp)}</div>
                    <div className="stat-tile-lbl">mean total comp</div>
                  </div>
                </div>

                <div className="table-wrap mb-12">
                  <table className="table">
                    <thead>
                      <tr>
                        <th>Department</th>
                        <th className="td-num">Headcount</th>
                        <th className="td-num">Mean base</th>
                        <th className="td-num">Mean total comp</th>
                      </tr>
                    </thead>
                    <tbody>
                      {Object.entries(agg.by_department).map(([dept, d]) => (
                        <tr key={dept}>
                          <td>{dept}</td>
                          <td className="td-num">{d.count}</td>
                          <td className="td-num">{formatDec(d.mean_base_salary)}</td>
                          <td className="td-num">{formatDec(d.mean_total_comp)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                {rows ? (
                  <div>
                    <div className="badge-row mb-8">
                      <Tag tone="ok">Raw rows unlocked (FullRaw)</Tag>
                      <span className="tiny muted">Synthetic records — decrypted inside enclave boundary</span>
                    </div>
                    <div className="table-wrap" style={{ maxHeight: 320, overflowY: 'auto' }}>
                      <table className="table">
                        <thead>
                          <tr>
                            <th>ID</th>
                            <th>Name</th>
                            <th>Dept</th>
                            <th>Region</th>
                            <th className="td-num">Base</th>
                            <th className="td-num">Bonus</th>
                            <th>Tax last4</th>
                          </tr>
                        </thead>
                        <tbody>
                          {rows.map((r) => (
                            <tr key={r.employee_id}>
                              <td className="td-mono">{r.employee_id}</td>
                              <td>{r.employee_name}</td>
                              <td>{r.department}</td>
                              <td className="td-mono">{r.region}</td>
                              <td className="td-num">{formatInt(r.base_salary)}</td>
                              <td className="td-num">{formatInt(r.bonus)}</td>
                              <td className="td-mono">{r.tax_id_last4}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                ) : (
                  <div className="callout callout-warn small">
                    <strong>Raw records redacted:</strong> <code>rows: null</code> — key envelope scope is <code>{bundle.scope}</code>. Only aggregates are emitted and signed.
                  </div>
                )}
              </div>
            )}
          </Card>

          {last?.ok && bundle && (
            <Card
              title="Signed result attestation bundle"
              subtitle="Self-contained JSON any third party can verify offline without contacting the compute host"
              right={
                <div className="flex items-center" style={{ whiteSpace: 'nowrap', gap: 14 }}>
                  {last.bundle_valid_offline && <span className="plain-tone tone-ok">Offline verification passed</span>}
                  <DecisionBadge decision={bundle.decision} />
                </div>
              }
            >
              <div className="grid-3 mb-12">
                <div className="tiny muted">Scope: <strong className="td-mono" style={{ color: 'var(--text-0)' }}>{bundle.scope}</strong></div>
                <div className="tiny muted">Trust mode: <strong className="td-mono" style={{ color: 'var(--text-0)' }}>{bundle.trust_mode}</strong></div>
                <div className="tiny muted">Posture used: <strong className="td-mono" style={{ color: 'var(--text-0)' }}>{String(bundle.posture_used)}</strong></div>
                <div className="tiny muted">Session: <span className="td-mono">{bundle.session_id}</span></div>
                <div className="tiny muted">Key released: <span className="td-mono">{formatClockTime(bundle.key_released_at_ms).slice(0, 8)}</span></div>
                <div className="tiny muted">Key expires: <span className="td-mono">{formatClockTime(bundle.expires_at_ms).slice(0, 8)}</span></div>
              </div>
              <HexBlock label="Result SHA-384 digest (signed in preimage)" hex={bundle.result_digest_sha384_hex} previewLen={96} />
              <HexBlock label="Enclave ECDSA signature over preimage (quote-certified public_key)" hex={bundle.enclave_signature_hex} previewLen={96} />
              <div className="btn-row">
                <button type="button" className="btn btn-primary" onClick={() => { const s = bundleJsonFor(last); if (s) openInVerifier(s, `Bundle ${bundle.job_id} (${bundle.scope})`); }}>
                  Load in Offline Verifier →
                </button>
                <button type="button" className="btn" onClick={() => { const s = bundleJsonFor(last); if (s) downloadJson(`${bundle.job_id}-${bundle.scope}.bundle.json`, s); }}>
                  Download bundle (.json)
                </button>
              </div>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}
