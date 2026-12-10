import React, { useRef, useState } from 'react';
import { runSafely, useLab } from '../context';
import type { CustomPostureInput, IamPrivilege, NetworkExposure } from '../types';
import { Card, CheckRow, DecisionBadge, HexBlock, ScopeBadge, ScoreGauge, Tag } from '../components/ui';
import { TimelineChart } from '../components/TimelineChart';
import {
  decisionMeta,
  formatClockTime,
  formatDuration,
  formatInt,
  shortHex,
} from '../utils/format';

interface PresetDef {
  id: string;
  title: string;
  desc: string;
  mutation?: string;
}

const GROUPS: { title: string; subtitle: string; items: PresetDef[] }[] = [
  {
    title: '1 · Posture risk landscape',
    subtitle: 'Quote is valid & pinned — vary environment risk',
    items: [
      { id: 'clean', title: 'Clean baseline', desc: 'Private, no CVEs, least-priv IAM → FullRaw' },
      { id: 'public-ip', title: 'Public IP exposure', desc: 'Internet exposed, no CVEs → scoped (74)' },
      { id: 'kev-cve', title: 'Critical KEV (internal)', desc: 'KEV 9.8 CVE on private host → scoped (74)' },
      { id: 'overprivileged-iam', title: 'Admin IAM role', desc: 'Admin IAM blast radius → scoped (76)' },
      { id: 'moderate-risk', title: 'Moderate drift', desc: 'Internal + SSH + medium CVE → scoped (71)' },
      { id: 'toxic-combo', title: 'Toxic combination', desc: 'Public + KEV + admin IAM → defer / revoke' },
    ],
  },
  {
    title: '2 · Quote & TCB attacks',
    subtitle: 'Hard fail-closed gates — posture cannot rescue',
    items: [
      { id: 'wrong-pcr0', title: 'Wrong PCR0 binary', desc: 'Modified enclave image → refuse' },
      { id: 'stale-tcb', title: 'Stale TCB (old kernel)', desc: 'Deprecated PCR1 → defer new / revoke active' },
      { id: 'unknown-kernel', title: 'Unknown kernel', desc: 'PCR1 not allowlisted → hard refuse' },
      { id: 'expired-leaf', title: 'Expired leaf cert', desc: 'Chain OK, signature OK — expiry fails', mutation: 'expired-leaf' },
      { id: 'tamper-cose', title: 'Tampered COSE sig', desc: '1 bit flipped in ES384 signature', mutation: 'tamper-cose' },
      { id: 'swap-pubkey', title: 'Key swap (A14)', desc: 'Swap public_key in payload → sig breaks', mutation: 'swap-pubkey' },
    ],
  },
  {
    title: '3 · Replay, splicing & PKI',
    subtitle: 'Evidence authenticity vs. binding vs. freshness',
    items: [
      { id: 'stale-posture', title: 'Stale posture (10 min)', desc: 'Old scan > 120s TTL → defer new' },
      { id: 'splice-posture', title: 'Cross-host splice (A10)', desc: 'Neighbor clean posture spliced → refuse' },
      { id: 'rogue-root', title: 'Rogue root in cabundle', desc: 'Attacker CA root → pinned root refuses', mutation: 'rogue-root' },
      { id: 'future-leaf', title: 'Not-yet-valid cert', desc: 'Leaf cert starts in 2027 → validity fails', mutation: 'future-leaf' },
      { id: 'bad-nonce', title: 'Nonce mismatch', desc: 'Quote binds wrong challenge nonce', mutation: 'bad-nonce' },
      { id: '__replay__', title: '↻ Replay last exchange', desc: 'Replay exact captured (nonce, quote, posture)' },
    ],
  },
];

export function ThreatLab() {
  const { api, snap, lastResponse, lastIngest, setBanner, setTab, applyActionResult, syncTickResult, setFocusSession } = useLab();
  const [autoRun, setAutoRun] = useState(false);
  const [onlyFailed, setOnlyFailed] = useState(false);
  const timerRef = useRef<number | null>(null);

  const claims = snap.posture_claims_template;
  const kevCount = claims.vulnerabilities.filter((v) => v.kev).length;
  const medCount = claims.vulnerabilities.filter((v) => !v.kev).length;
  const isR1 = snap.threat_model === 'honest_but_curious_provider';

  const pushCustom = (patch: CustomPostureInput, runNow: boolean) => {
    runSafely(setBanner, () => {
      api.setCustomPosture(patch);
      if (runNow || autoRun) {
        if (autoRun && !runNow) {
          if (timerRef.current != null) window.clearTimeout(timerRef.current);
          timerRef.current = window.setTimeout(() => {
            try {
              const r = api.requestKey(null);
              applyActionResult(r);
            } catch (e) {
              setBanner({ kind: 'error', text: (e as Error).message });
            }
          }, 220);
          return;
        }
        const r = api.requestKey(null);
        applyActionResult(r);
      } else {
        const s = api.snapshot();
        applyActionResult({ ok: true, error: null, response: lastResponse, ingest_outcome: null, ingest_error: null, note: null, snapshot: s });
      }
    });
  };

  const clickPreset = (p: PresetDef) => {
    runSafely(setBanner, () => {
      if (p.id === '__replay__') {
        const r = api.replayLast();
        applyActionResult(r);
        return;
      }
      api.applyPreset(p.id);
      const r = api.requestKey(p.mutation ?? null);
      applyActionResult(r, `${p.title}: broker decided ${r.response?.decision.toUpperCase() ?? ''}.`, 'info');
    });
  };

  const doReattest = (sid?: string | null) => {
    runSafely(setBanner, () => {
      const r = api.reattest(sid ?? null);
      applyActionResult(r);
    });
  };

  const doTickAll = (advanceMs: number, runReattest: boolean) => {
    runSafely(setBanner, () => {
      const r = api.tickAll(advanceMs, runReattest);
      const note = runReattest
        ? `Clock advanced by ${formatDuration(advanceMs)} and ran re-attestation on active sessions.`
        : `Clock advanced by ${formatDuration(advanceMs)} WITHOUT re-attestation (posture ages and keys expire naturally).`;
      syncTickResult(r.snapshot, r.responses, note);
    });
  };

  const resp = lastResponse;
  const sb = resp?.score_breakdown ?? null;
  const previewSb = snap.posture_preview.score_breakdown;

  const qChecks = resp ? resp.quote_report.checks.filter((c) => !onlyFailed || !c.passed) : [];
  const pChecks = resp ? resp.posture_report.checks.filter((c) => !onlyFailed || !c.passed) : [];
  const failedCount = resp
    ? [...resp.quote_report.checks, ...resp.posture_report.checks, resp.posture_binding_check].filter((c) => !c.passed).length
    : 0;

  return (
    <div>
      {/* KPI counters */}
      <div className="kpi-row">
        <div className="kpi-card tone-ok">
          <div className="kpi-val">{snap.decision_counts['release'] ?? 0}</div>
          <div className="kpi-label">release</div>
          <div className="kpi-sub">FullRaw key envelope released</div>
        </div>
        <div className="kpi-card tone-warn">
          <div className="kpi-val">{snap.decision_counts['release-scoped'] ?? 0}</div>
          <div className="kpi-label">release-scoped</div>
          <div className="kpi-sub">AggregateOnly key released</div>
        </div>
        <div className="kpi-card tone-defer">
          <div className="kpi-val">{snap.decision_counts['defer'] ?? 0}</div>
          <div className="kpi-label">defer</div>
          <div className="kpi-sub">no key / probation hold</div>
        </div>
        <div className="kpi-card tone-danger">
          <div className="kpi-val">{snap.decision_counts['refuse'] ?? 0}</div>
          <div className="kpi-label">refuse</div>
          <div className="kpi-sub">hard fail-closed gate</div>
        </div>
        <div className="kpi-card tone-revoke">
          <div className="kpi-val">{snap.decision_counts['revoke'] ?? 0}</div>
          <div className="kpi-label">revoke</div>
          <div className="kpi-sub">session terminated ({snap.revoked_sessions_recent.length} revoked)</div>
        </div>
      </div>

      {/* Preset gallery */}
      <div className="grid-3">
        {GROUPS.map((g) => (
          <Card key={g.title} title={g.title} subtitle={g.subtitle}>
            <div className="preset-grid">
              {g.items.map((p) => {
                const active = snap.active_preset === p.id || (p.id === '__replay__' && false);
                return (
                  <button
                    key={p.id}
                    type="button"
                    className={`preset-btn${active ? ' active' : ''}`}
                    style={p.id === '__replay__' ? { borderStyle: 'dashed' } : undefined}
                    onClick={() => clickPreset(p)}
                  >
                    <div className="preset-title">{p.title}</div>
                    <div className="preset-desc">{p.desc}</div>
                  </button>
                );
              })}
            </div>
          </Card>
        ))}
      </div>

      <div className="lab-layout">
        {/* LEFT COLUMN */}
        <div>
          <Card
            title="Environment knobs"
            subtitle="Preview score updates live in Rust (no key release until requested)"
            right={
              <label className="tiny muted flex items-center gap-8" style={{ cursor: 'pointer' }}>
                <input type="checkbox" checked={autoRun} onChange={(e) => setAutoRun(e.target.checked)} />
                auto-run
              </label>
            }
          >
            <div className="callout callout-info small mb-12" style={{ padding: '9px 11px' }}>
              <div className="flex justify-between items-center wrap gap-8">
                <strong style={{ fontSize: 13 }}>Preview score: {previewSb.score}/100</strong>
                <Tag tone={previewSb.score >= 85 ? 'ok' : previewSb.score >= 55 ? 'warn' : 'danger'}>
                  {previewSb.toxic_combination ? 'toxic' : previewSb.score >= 85 ? 'clean band' : previewSb.score >= 55 ? 'scoped band' : 'high-risk band'}
                </Tag>
              </div>
              <div className="tiny mt-8">{snap.posture_preview.predicted_band}</div>
              {snap.posture_preview.posture_would_be_stale && (
                <div className="tiny mt-8" style={{ color: 'var(--warn-text)' }}>
                  Posture age ({Math.round(snap.posture_preview.posture_age_ms / 1000)}s) exceeds TTL ({Math.round(snap.posture_preview.posture_ttl_ms / 1000)}s) → treated stale.
                </div>
              )}
            </div>

            <div className="field">
              <div className="field-label">Network exposure</div>
              <div className="seg">
                {(['private', 'internal', 'public'] as NetworkExposure[]).map((v) => (
                  <button key={v} type="button" className={claims.network_exposure === v ? 'active' : ''} onClick={() => pushCustom({ network_exposure: v }, false)}>
                    {v}
                  </button>
                ))}
              </div>
            </div>

            <div className="field">
              <div className="field-label">Host IAM privilege</div>
              <div className="seg">
                {(
                  [
                    ['least_priv', 'least priv'],
                    ['broad', 'broad'],
                    ['admin', 'admin'],
                  ] as [IamPrivilege, string][]
                ).map(([v, label]) => (
                  <button key={v} type="button" className={claims.iam_privilege === v ? 'active' : ''} onClick={() => pushCustom({ iam_privilege: v }, false)}>
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div className="field">
              <div className="field-label">
                <span>Critical KEV vulnerabilities</span>
                <span className="val">{kevCount}</span>
              </div>
              <input type="range" min={0} max={4} step={1} value={kevCount} onChange={(e) => pushCustom({ critical_kev_count: Number(e.target.value) }, false)} />
            </div>

            <div className="field">
              <div className="field-label">
                <span>Non-KEV medium CVEs (CVSS 5.3)</span>
                <span className="val">{medCount}</span>
              </div>
              <input type="range" min={0} max={6} step={1} value={medCount} onChange={(e) => pushCustom({ medium_cve_count: Number(e.target.value) }, false)} />
            </div>

            <div className="field">
              <div className="field-label">
                <span>Posture scan age</span>
                <span className="val">{Math.round(snap.posture_age_ms / 1000)} s (TTL {Math.round(snap.posture_preview.posture_ttl_ms / 1000)} s)</span>
              </div>
              <input type="range" min={0} max={240} step={5} value={Math.min(240, Math.round(snap.posture_age_ms / 1000))} onChange={(e) => pushCustom({ posture_age_seconds: Number(e.target.value) }, false)} />
            </div>

            <div className="toggle-row">
              <span>Open SSH port 22 (high-risk)</span>
              <input type="checkbox" checked={claims.open_ports.includes(22)} onChange={(e) => pushCustom({ port_22: e.target.checked }, false)} />
            </div>
            <div className="toggle-row">
              <span>Open RDP port 3389 (high-risk)</span>
              <input type="checkbox" checked={claims.open_ports.includes(3389)} onChange={(e) => pushCustom({ port_3389: e.target.checked }, false)} />
            </div>
            <div className="toggle-row">
              <span>Unencrypted outbound egress</span>
              <input type="checkbox" checked={claims.unencrypted_egress} onChange={(e) => pushCustom({ unencrypted_egress: e.target.checked }, false)} />
            </div>

            <div className="section-kicker">Attested PCR knobs</div>
            <div className="field">
              <div className="field-label">Kernel PCR1 (TCB patch floor)</div>
              <select
                className="select-input"
                value={
                  snap.policy_view.approved_pcr1_hex.some((h) => h.toLowerCase() === snap.policy_view.current_enclave_pcr1_hex.toLowerCase())
                    ? 'current'
                    : snap.policy_view.deprecated_pcr1_hex.some((h) => h.toLowerCase() === snap.policy_view.current_enclave_pcr1_hex.toLowerCase())
                      ? 'stale'
                      : 'unknown'
                }
                onChange={(e) => pushCustom({ kernel_mode: e.target.value as 'current' | 'stale' | 'unknown' }, false)}
              >
                <option value="current">Current approved kernel</option>
                <option value="stale">Deprecated kernel (stale TCB)</option>
                <option value="unknown">Unknown unallowlisted kernel</option>
              </select>
            </div>
            <div className="field">
              <div className="field-label">Enclave image PCR0</div>
              <div className="seg">
                <button
                  type="button"
                  className={snap.policy_view.expected_pcr0_hex.toLowerCase() === snap.policy_view.current_enclave_pcr0_hex.toLowerCase() ? 'active' : ''}
                  onClick={() => pushCustom({ image_mode: 'good' }, false)}
                >
                  Pinned EIF
                </button>
                <button
                  type="button"
                  className={snap.policy_view.expected_pcr0_hex.toLowerCase() !== snap.policy_view.current_enclave_pcr0_hex.toLowerCase() ? 'active' : ''}
                  onClick={() => pushCustom({ image_mode: 'tampered' }, false)}
                >
                  Tampered EIF
                </button>
              </div>
            </div>

            <div className="btn-row mt-12">
              <button type="button" className="btn btn-primary" style={{ flex: 1 }} onClick={() => pushCustom({}, true)}>
                Request Fresh Key
              </button>
              <button type="button" className="btn btn-ghost" onClick={() => { runSafely(setBanner, () => { const r = api.requestKey(null); applyActionResult(r); }); }}>
                With preview
              </button>
            </div>
          </Card>

          <Card
            title="Continuous sessions"
            subtitle={`${snap.active_sessions.length} active in broker · ${snap.consumed_nonces} nonces consumed`}
          >
            {snap.active_sessions.length === 0 ? (
              <p className="muted small">No active sessions. Run a clean or scoped key request above — session stays alive and can be re-attested continuously.</p>
            ) : (
              <div className="table-wrap mb-12">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Session</th>
                      <th>Scope</th>
                      <th>Rev</th>
                      <th>Expires in</th>
                    </tr>
                  </thead>
                  <tbody>
                    {snap.active_sessions.map((s) => {
                      const focused = snap.focus_session_id === s.session_id;
                      const rem = s.current_envelope_expires_at_ms - snap.now_ms;
                      return (
                        <tr key={s.session_id} className={`row-click${focused ? ' row-focus' : ''}`} onClick={() => setFocusSession(s.session_id)}>
                          <td className="td-mono">
                            {s.session_id}
                            <div className="tiny muted">{s.status} · click to focus</div>
                          </td>
                          <td>
                            <ScopeBadge scope={s.current_scope} />
                            {s.consecutive_soft_failures > 0 && <div className="tiny" style={{ color: 'var(--warn-text)' }}>fails={s.consecutive_soft_failures}</div>}
                          </td>
                          <td className="td-mono">{s.key_revision}</td>
                          <td className="td-mono" style={{ color: rem < 15_000 ? 'var(--warn-text)' : undefined }}>{formatDuration(rem)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
            <div className="btn-row mb-8">
              <button type="button" className="btn btn-sm btn-primary" onClick={() => doReattest()}>
                Re-attest focused now
              </button>
              <button type="button" className="btn btn-sm" onClick={() => doTickAll(15_000, true)}>
                +15s & tick all active
              </button>
            </div>
            <div className="btn-row">
              <button type="button" className="btn btn-sm btn-ghost" onClick={() => doTickAll(15_000, false)}>
                +15s clock only
              </button>
              <button type="button" className="btn btn-sm btn-ghost" onClick={() => doTickAll(60_000, false)}>
                +60s clock only
              </button>
            </div>
            {snap.revoked_sessions_recent.length > 0 && (
              <div className="mt-12">
                <div className="section-kicker" style={{ marginTop: 4 }}>Recently revoked (session table)</div>
                <div className="flex wrap gap-8">
                  {snap.revoked_sessions_recent.slice(0, 6).map((r) => (
                    <Tag key={r.session_id} tone="revoke" title={`Revoked at ${formatClockTime(r.last_attested_at_ms)}`}>
                      {r.session_id} · {r.current_scope}
                    </Tag>
                  ))}
                </div>
              </div>
            )}
          </Card>

          <Card title="Inside enclave (key material)" subtitle="Secrets exist only in Rust memory, never in JSON snapshots">
            <div className="tiny muted mb-8">
              Current PCR0 matches pin:{' '}
              <strong style={{ color: snap.policy_view.expected_pcr0_hex.toLowerCase() === snap.policy_view.current_enclave_pcr0_hex.toLowerCase() ? 'var(--ok-text)' : 'var(--danger-text)' }}>
                {snap.policy_view.expected_pcr0_hex.toLowerCase() === snap.policy_view.current_enclave_pcr0_hex.toLowerCase() ? 'YES' : 'NO (mismatch)'}
              </strong>
            </div>
            {snap.enclave.held_keys.length === 0 ? (
              <p className="muted small">Enclave holds no unsealed DEKs right now.</p>
            ) : (
              snap.enclave.held_keys.map((k) => (
                <div key={k.session_id} className="callout small mb-8" style={{ padding: '8px 10px' }}>
                  <div className="flex justify-between items-center wrap gap-8">
                    <span className="td-mono">{k.session_id}</span>
                    <ScopeBadge scope={k.scope} />
                  </div>
                  <div className="tiny muted mt-8">
                    rev {k.key_revision} · expires in {formatDuration(k.expires_at_ms - snap.now_ms)} · DEK sha384 commitment <code>{k.key_commitment_sha384_prefix}…</code>
                  </div>
                </div>
              ))
            )}
          </Card>
        </div>

        {/* RIGHT COLUMN */}
        <div>
          <Card
            title="Trust broker decision"
            subtitle={
              resp
                ? `${resp.audit_event_id} · ${resp.job_id} · issued ${formatClockTime(resp.issued_at_ms)} · nonce ${shortHex(resp.nonce_hex, 10, 6)}`
                : 'Run any scenario or click "Request Fresh Key" to invoke real Rust verification & policy'
            }
            right={resp ? <DecisionBadge decision={resp.decision} big /> : undefined}
          >
            {!resp ? (
              <div className="callout callout-info">
                <p className="mt-8 mb-8" style={{ marginTop: 0 }}>
                  This is not a mock UI. Every click invokes the Rust <code>TrustBroker</code> compiled to WebAssembly in your browser:
                  CBOR COSE_Sign1 ES384 signature verification, X.509 chain validation to a pinned root, nonce ledger, cross-domain posture binding, composite policy, and ECDH/HKDF/AES-256-GCM key wrapping.
                </p>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => runSafely(setBanner, () => { api.applyPreset('clean'); applyActionResult(api.requestKey(null)); })}
                >
                  Run clean baseline key request
                </button>
              </div>
            ) : (
              <>
                <div className="decision-hero">
                  <ScoreGauge score={resp.trust_score} />
                  <div className="decision-main">
                    <div className="badge-row small muted">
                      <span>Scope: <ScopeBadge scope={resp.scope} />{resp.scope ? ` (${resp.scope === 'FullRaw' ? 'raw records + aggregates' : 'aggregates only'})` : ''}</span>
                      <span>· Trust mode: <span className="mono" style={{ color: resp.trust_mode === 'context-aware' ? 'var(--ok-text)' : 'var(--warn-text)', fontWeight: 650 }}>{resp.trust_mode}</span></span>
                      <span>· Posture in decision: <strong style={{ color: 'var(--text-1)' }}>{resp.posture_used ? 'used' : 'ignored'}</strong></span>
                    </div>
                    {(resp.down_scoped || resp.session_probation) && (
                      <div className="tiny mt-8" style={{ color: 'var(--warn-text)', fontWeight: 650 }}>
                        {resp.down_scoped ? 'Session down-scoped from FullRaw to AggregateOnly. ' : ''}{resp.session_probation ? `Probation hold (grace ticks left: ${resp.grace_ticks_remaining}).` : ''}
                      </div>
                    )}
                    <ul className="reasons-list">
                      {resp.reasons.map((r, i) => (
                        <li key={i}>{r}</li>
                      ))}
                    </ul>
                    <div className="tiny muted mono mt-8">Codes: {resp.reason_codes.join(' · ')}</div>
                  </div>
                </div>

                {lastIngest?.error && <div className="ingest-strip ingest-err mt-12">Enclave rejected key ingest: {lastIngest.error}</div>}
                {lastIngest?.outcome && (
                  <div className={`ingest-strip mt-12${lastIngest.outcome.action === 'no_key_material_released' ? ' ingest-warn' : ''}`}>
                    <strong>Enclave side:</strong> {lastIngest.outcome.detail}
                    {lastIngest.outcome.session_id ? <span className="td-mono muted"> ({lastIngest.outcome.session_id})</span> : null}
                  </div>
                )}

                {resp.wrapped_key ? (
                  <div className="mt-12">
                    <HexBlock label={`Key envelope ciphertext (${resp.wrapped_key.aead} over ${resp.wrapped_key.kem} + ${resp.wrapped_key.kdf})`} hex={resp.wrapped_key.ciphertext_hex} previewLen={120} />
                    <div className="tiny muted">
                      Wrapped to quote-certified enclave <code>public_key</code> ({shortHex(resp.quote_report.decoded?.public_key_hex ?? '', 16, 8)}). Outer label{' '}
                      <code>{resp.wrapped_key.scope_label_untrusted}</code> is display-only; inner scope inside ciphertext governs. Expiry in{' '}
                      {resp.expires_at_ms ? formatDuration(resp.expires_at_ms - snap.now_ms) : '—'} · next re-attest recommended in {formatDuration(resp.reattest_after_ms)}.
                    </div>
                  </div>
                ) : (
                  <div className="callout small mt-12" style={{ color: 'var(--text-2)' }}>
                    Key material released: <strong>none</strong> — broker response contains no <code>wrapped_key</code> (verified by invariant tests: non-release decisions never carry key envelopes).
                  </div>
                )}

                <div className="btn-row mt-12">
                  <button type="button" className="btn btn-sm btn-primary" onClick={() => setTab('compute')}>
                    Open Sealed Compute demo →
                  </button>
                </div>
              </>
            )}
          </Card>

          <Card
            title="Score breakdown & toxic combination legs"
            subtitle={resp?.score_breakdown ? `Showing breakdown of last decision (or live preview below when decision had no score)` : 'Live environment posture breakdown (computed by Rust score_posture)'}
            right={resp?.score_breakdown ? <Tag tone="neutral">last decision</Tag> : <Tag tone="neutral">live preview</Tag>}
          >
            {(() => {
              const b = resp?.score_breakdown ?? previewSb;
              const legs = b.toxic_legs;
              return (
                <>
                  <div className="small muted mb-8">
                    Score = max(0, 100 − penalties) → <strong style={{ color: 'var(--text-0)' }}>{b.score}/100</strong>
                    <span className="muted"> (release ≥ 85 · scoped 55–84 · below 55 defer/revoke)</span>
                  </div>
                  {b.factors.length === 0 ? (
                    <p className="small muted" style={{ margin: '6px 0 10px' }}>No risk penalties — clean posture claims contribute 0 penalty points.</p>
                  ) : (
                    b.factors.map((f) => (
                      <div key={f.name} className="factor-row">
                        <div className="factor-top">
                          <span className="factor-name">{f.name}</span>
                          <span className="factor-pen">−{f.penalty}</span>
                        </div>
                        <div className="factor-track">
                          <div className="factor-fill" style={{ width: `${Math.min(100, f.penalty * 2)}%` }} />
                        </div>
                        <div className="tiny muted" style={{ marginTop: 2 }}>{f.detail}</div>
                      </div>
                    ))
                  )}
                  <div className="legs-row">
                    <div className={`leg-box ${legs.internet_exposed ? 'leg-on' : 'leg-off'}`}>
                      <span className="leg-dot">{legs.internet_exposed ? '●' : '○'}</span>
                      Internet exposed
                    </div>
                    <div className={`leg-box ${legs.critical_kev ? 'leg-on' : 'leg-off'}`}>
                      <span className="leg-dot">{legs.critical_kev ? '●' : '○'}</span>
                      Critical KEV CVE
                    </div>
                    <div className={`leg-box ${legs.admin_iam ? 'leg-on' : 'leg-off'}`}>
                      <span className="leg-dot">{legs.admin_iam ? '●' : '○'}</span>
                      Admin IAM role
                    </div>
                  </div>
                  <div className="tiny muted mt-8">
                    All three legs together = toxic combination ({b.toxic_combination ? <strong style={{ color: 'var(--danger-text)' }}>ACTIVE</strong> : 'not active'}) — hard context trigger regardless of score.
                  </div>
                </>
              );
            })()}
          </Card>

          {resp && (
            <Card
              title="Step-by-step verification trace"
              subtitle={resp.quote_report.summary_reason}
              right={
                <button type="button" className={`btn btn-sm${onlyFailed ? ' btn-danger' : ''}`} onClick={() => setOnlyFailed((v) => !v)}>
                  {onlyFailed ? `Showing failures (${failedCount})` : `Filter failures (${failedCount})`}
                </button>
              }
            >
              <div className={`callout ${resp.posture_binding_check.passed ? 'callout-info' : 'callout-danger'} mb-12`} style={{ padding: '10px 12px' }}>
                <div className="flex justify-between items-center wrap gap-8">
                  <strong className="small">Cross-domain evidence binding (A10 defense)</strong>
                  <Tag tone={resp.posture_binding_check.passed ? 'ok' : 'danger'}>{resp.posture_binding_check.passed ? 'Bound' : 'Mismatch'}</Tag>
                </div>
                <div className="tiny mt-8">{resp.posture_binding_check.detail}</div>
                <div className="tiny muted mt-8">
                  {isR1
                    ? 'Posture module_id & PCR3 (host IAM role measurement) must equal quote module_id and signed PCR3 — prevents splicing a neighbor’s clean posture.'
                    : 'R2 mode: broker skips posture binding and policy checks in quote-only fallback (hardware quote gates still enforced).'}
                </div>
              </div>

              <details className="trace-group" open>
                <summary>
                  <span>Enclave quote verification ({qChecks.length} checks)</span>
                  <Tag tone={resp.quote_report.hard_gates_ok ? (resp.quote_report.stale_tcb ? 'warn' : 'ok') : 'danger'}>
                    {resp.quote_report.hard_gates_ok ? (resp.quote_report.stale_tcb ? 'stale TCB' : 'pass') : 'fail'}
                  </Tag>
                </summary>
                <div className="trace-body">
                  {resp.quote_report.decoded && (
                    <div className="code-box" style={{ whiteSpace: 'pre-wrap', fontSize: 11 }}>
                      {`module_id   : ${resp.quote_report.decoded.module_id}\ncert subject: ${resp.quote_report.decoded.cert_subject}\ncert validity: ${formatClockTime(resp.quote_report.decoded.cert_not_before_ms)} → ${formatClockTime(resp.quote_report.decoded.cert_not_after_ms)}\nchain length: ${resp.quote_report.decoded.chain.length} certs · COSE bytes: ${formatInt(resp.quote_report.decoded.quote_cose_bytes)}`}
                    </div>
                  )}
                  <div className="check-list">
                    {qChecks.map((c, i) => <CheckRow key={`${c.id}-${i}`} check={c} />)}
                    {qChecks.length === 0 && <p className="tiny muted">No checks match current filter.</p>}
                  </div>
                </div>
              </details>

              <details className="trace-group">
                <summary>
                  <span>Posture attestation verification ({pChecks.length} checks)</span>
                  <Tag tone={resp.posture_report.hard_gates_ok ? (resp.posture_report.stale_posture ? 'warn' : 'ok') : 'danger'}>
                    {resp.posture_report.hard_gates_ok ? (resp.posture_report.stale_posture ? 'stale' : 'verified') : 'rejected'}
                  </Tag>
                </summary>
                <div className="trace-body">
                  <div className="check-list">
                    {pChecks.map((c, i) => <CheckRow key={`${c.id}-${i}`} check={c} />)}
                    {pChecks.length === 0 && <p className="tiny muted">No checks match current filter.</p>}
                  </div>
                </div>
              </details>

              {resp.quote_report.decoded && (
                <HexBlock label="Root CA SHA-384 fingerprint pinned in verifier (NOT AWS hardware root)" hex={resp.quote_report.trust_anchor.root_sha384} previewLen={96} />
              )}
            </Card>
          )}

          <Card title="Trust score timeline & recent events" subtitle="Scored decisions plotted against release (85) and scoped (55) thresholds">
            <TimelineChart entries={snap.timeline} />
            <div className="mt-12">
              {snap.timeline
                .slice(-6)
                .reverse()
                .map((t) => {
                  const m = decisionMeta(t.decision);
                  return (
                    <div key={t.seq} className="toggle-row" style={{ padding: '6px 0' }}>
                      <div className="small">
                        <span className="muted tiny">#{t.seq} {formatClockTime(t.at_ms)}</span> · {t.label}
                      </div>
                      <Tag tone={m.tone}>{t.score != null ? `${m.short} (${t.score})` : t.decision}</Tag>
                    </div>
                  );
                })}
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}
