import React, { useRef, useState } from 'react';
import { runSafely, useLab } from '../context';
import type { CustomPostureInput, IamPrivilege, NetworkExposure } from '../types';
import { Card, CheckRow, DecisionBadge, HexBlock, ScopeBadge, ScoreGauge, Tag } from '../components/ui';
import { TimelineChart } from '../components/TimelineChart';
import { WorkflowStrip } from '../components/WorkflowStrip';
import { decisionMeta, formatClockTime, formatDuration, shortHex } from '../utils/format';

type PresetKey =
  | 'clean' | 'public-ip' | 'kev-cve' | 'overprivileged-iam' | 'moderate-risk' | 'toxic-combo'
  | 'wrong-pcr0' | 'stale-tcb' | 'unknown-kernel' | 'expired-leaf' | 'tamper-cose' | 'swap-pubkey'
  | 'stale-posture' | 'splice-posture' | 'rogue-root' | 'future-leaf' | 'bad-nonce' | '__replay__';

interface PresetDef { id: PresetKey; label: string; desc: string; tone: 'ok' | 'warn' | 'danger'; mutation?: string }

const GROUPS: { title: string; items: PresetDef[] }[] = [
  {
    title: 'Posture',
    items: [
      { id: 'clean', label: 'Clean', desc: 'Private, no CVEs, least-priv IAM → FullRaw release.', tone: 'ok' },
      { id: 'public-ip', label: 'Public IP', desc: 'Internet-exposed host → elevated risk, AggregateOnly scoped release.', tone: 'warn' },
      { id: 'kev-cve', label: 'Critical KEV', desc: 'Actively exploited CVE on internal host → scoped release.', tone: 'warn' },
      { id: 'overprivileged-iam', label: 'Admin IAM', desc: 'Admin IAM blast radius → scoped release.', tone: 'warn' },
      { id: 'moderate-risk', label: 'Moderate drift', desc: 'Internal + SSH + medium CVE + broad IAM → scoped release.', tone: 'warn' },
      { id: 'toxic-combo', label: 'Toxic combo', desc: 'Public + critical KEV + admin IAM → defer (new) / revoke (session).', tone: 'danger' },
    ],
  },
  {
    title: 'Quote / TCB',
    items: [
      { id: 'wrong-pcr0', label: 'Wrong PCR0', desc: 'Modified enclave image fails the exact PCR0 pin → refuse.', tone: 'danger' },
      { id: 'stale-tcb', label: 'Stale TCB', desc: 'Deprecated kernel PCR1 → defer on new request, revoke on active session.', tone: 'warn' },
      { id: 'unknown-kernel', label: 'Unknown kernel', desc: 'PCR1 outside approved/deprecated sets → hard refuse.', tone: 'danger' },
      { id: 'expired-leaf', label: 'Expired cert', desc: 'Chain & COSE signature pass; leaf validity fails.', tone: 'danger', mutation: 'expired-leaf' },
      { id: 'tamper-cose', label: 'Tampered COSE', desc: 'One flipped signature bit breaks ES384 verification.', tone: 'danger', mutation: 'tamper-cose' },
      { id: 'swap-pubkey', label: 'Key swap (A14)', desc: 'Attacker replaces public_key in quote payload → signature breaks.', tone: 'danger', mutation: 'swap-pubkey' },
    ],
  },
  {
    title: 'Evidence',
    items: [
      { id: 'stale-posture', label: 'Stale posture', desc: '10-minute-old posture scan (> 120s TTL) → defer.', tone: 'warn' },
      { id: 'splice-posture', label: 'Host splice (A10)', desc: 'Clean neighbor’s genuine posture spliced onto our quote → binding refuses.', tone: 'danger' },
      { id: 'rogue-root', label: 'Rogue root', desc: 'Attacker CA in cabundle → pinned root refuses.', tone: 'danger', mutation: 'rogue-root' },
      { id: 'future-leaf', label: 'Future cert', desc: 'Leaf cert not yet valid → validity window fails.', tone: 'danger', mutation: 'future-leaf' },
      { id: 'bad-nonce', label: 'Nonce mismatch', desc: 'Quote binds wrong challenge nonce → hard refuse.', tone: 'danger', mutation: 'bad-nonce' },
      { id: '__replay__', label: '↻ Replay last', desc: 'Resubmit the exact captured (nonce, quote, posture) → stateful ledger refuses.', tone: 'danger' },
    ],
  },
];

const PRESET_MAP: Record<string, PresetDef> = Object.fromEntries(GROUPS.flatMap((g) => g.items.map((p) => [p.id, p])));

export function ThreatLab() {
  const { api, snap, lastResponse, lastIngest, setBanner, setTab, applyActionResult, syncTickResult, setFocusSession } = useLab();
  const [autoRun, setAutoRun] = useState(false);
  const [knobsOpen, setKnobsOpen] = useState(false);
  const [reasonsExpanded, setReasonsExpanded] = useState(false);
  const [envelopeOpen, setEnvelopeOpen] = useState(false);
  const [eventsOpen, setEventsOpen] = useState(false);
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
            try { applyActionResult(api.requestKey(null)); }
            catch (e) { setBanner({ kind: 'error', text: (e as Error).message }); }
          }, 220);
          return;
        }
        applyActionResult(api.requestKey(null));
      } else {
        applyActionResult({ ok: true, error: null, response: lastResponse, ingest_outcome: null, ingest_error: null, note: null, snapshot: api.snapshot() });
      }
    });
  };

  const clickPreset = (p: PresetDef) => {
    runSafely(setBanner, () => {
      if (p.id === '__replay__') {
        applyActionResult(api.replayLast());
        return;
      }
      api.applyPreset(p.id);
      applyActionResult(api.requestKey(p.mutation ?? null));
    });
  };

  const doReattest = (sid?: string | null) => {
    runSafely(setBanner, () => applyActionResult(api.reattest(sid ?? null)));
  };

  const doTickAll = (advanceMs: number, runReattest: boolean) => {
    runSafely(setBanner, () => {
      const r = api.tickAll(advanceMs, runReattest);
      syncTickResult(r.snapshot, r.responses, runReattest
        ? `Advanced ${formatDuration(advanceMs)} and re-attested active sessions.`
        : `Advanced ${formatDuration(advanceMs)} without re-attestation (posture ages, keys expire naturally).`);
    });
  };

  const resp = lastResponse;
  const previewSb = snap.posture_preview.score_breakdown;
  const shownReasons = resp ? (reasonsExpanded ? resp.reasons : resp.reasons.slice(0, 2)) : [];
  const activeDesc = PRESET_MAP[snap.active_preset]?.desc ?? 'Adjust the environment knobs or pick any scenario above.';
  const allChecks = resp ? [...resp.quote_report.checks, ...resp.posture_report.checks, resp.posture_binding_check] : [];
  const passedChecks = allChecks.filter((c) => c.passed).length;

  return (
    <div>
      <WorkflowStrip activeStep={resp ? 4 : 1} decision={resp?.decision} />

      {/* Decision counters */}
      <div className="kpi-row">
        {(['release', 'release-scoped', 'defer', 'refuse', 'revoke'] as const).map((k) => (
          <div key={k} className={`kpi-card tone-${decisionMeta(k).tone}`}>
            <div className="kpi-val">{snap.decision_counts[k] ?? 0}</div>
            <div className="kpi-label">{k}</div>
          </div>
        ))}
      </div>

      {/* Compact scenario launcher */}
      <Card title="Run a scenario" subtitle={activeDesc}>
        {GROUPS.map((g) => (
          <div key={g.title} className="scenario-row">
            <span className="section-kicker" style={{ margin: 0 }}>{g.title}</span>
            <div className="scenario-chips">
              {g.items.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  className={`scenario-chip${snap.active_preset === p.id ? ' active' : ''}`}
                  onClick={() => clickPreset(p)}
                  title={p.desc}
                >
                  <span className={`outcome-dot ${p.tone}`} />
                  {p.label}
                </button>
              ))}
            </div>
          </div>
        ))}
      </Card>

      <div className="lab-layout">
        {/* LEFT: controls (collapsed by default) + sessions */}
        <div>
          <Card
            title="Environment knobs"
            right={
              <button type="button" className="btn btn-sm" onClick={() => setKnobsOpen((v) => !v)}>
                {knobsOpen ? 'Hide controls' : 'Customize'}
              </button>
            }
          >
            <div className="flex justify-between items-center gap-8 small">
              <span>Context score <strong style={{ color: previewSb.score >= 85 ? 'var(--ok-text)' : previewSb.score >= 55 ? 'var(--warn-text)' : 'var(--danger-text)' }}>{previewSb.score}/100</strong></span>
              <Tag tone={previewSb.toxic_combination ? 'danger' : previewSb.score >= 85 ? 'ok' : previewSb.score >= 55 ? 'warn' : 'defer'}>
                {previewSb.toxic_combination ? 'toxic combination' : previewSb.score >= 85 ? 'clean band' : previewSb.score >= 55 ? 'scoped band' : 'high-risk band'}
              </Tag>
            </div>
            {snap.posture_preview.posture_would_be_stale && <div className="tiny mt-8" style={{ color: 'var(--warn-text)' }}>Posture age exceeds TTL — treated stale.</div>}

            {knobsOpen && (
              <div className="mt-12">
                <div className="field">
                  <div className="field-label">Network exposure</div>
                  <div className="seg">
                    {(['private', 'internal', 'public'] as NetworkExposure[]).map((v) => (
                      <button key={v} type="button" className={claims.network_exposure === v ? 'active' : ''} onClick={() => pushCustom({ network_exposure: v }, false)}>{v}</button>
                    ))}
                  </div>
                </div>
                <div className="field">
                  <div className="field-label">Host IAM privilege</div>
                  <div className="seg">
                    {([['least_priv', 'least priv'], ['broad', 'broad'], ['admin', 'admin']] as [IamPrivilege, string][]).map(([v, lbl]) => (
                      <button key={v} type="button" className={claims.iam_privilege === v ? 'active' : ''} onClick={() => pushCustom({ iam_privilege: v }, false)}>{lbl}</button>
                    ))}
                  </div>
                </div>
                <div className="field">
                  <div className="field-label"><span>Critical KEV CVEs</span><span className="val">{kevCount}</span></div>
                  <input type="range" min={0} max={4} step={1} value={kevCount} onChange={(e) => pushCustom({ critical_kev_count: Number(e.target.value) }, false)} />
                </div>
                <div className="field">
                  <div className="field-label"><span>Non-KEV medium CVEs</span><span className="val">{medCount}</span></div>
                  <input type="range" min={0} max={6} step={1} value={medCount} onChange={(e) => pushCustom({ medium_cve_count: Number(e.target.value) }, false)} />
                </div>
                <div className="field">
                  <div className="field-label"><span>Posture scan age</span><span className="val">{Math.round(snap.posture_age_ms / 1000)}s / TTL {Math.round(snap.posture_preview.posture_ttl_ms / 1000)}s</span></div>
                  <input type="range" min={0} max={240} step={5} value={Math.min(240, Math.round(snap.posture_age_ms / 1000))} onChange={(e) => pushCustom({ posture_age_seconds: Number(e.target.value) }, false)} />
                </div>
                <div className="toggle-row"><span>Open SSH port 22</span><input type="checkbox" checked={claims.open_ports.includes(22)} onChange={(e) => pushCustom({ port_22: e.target.checked }, false)} /></div>
                <div className="toggle-row"><span>Open RDP port 3389</span><input type="checkbox" checked={claims.open_ports.includes(3389)} onChange={(e) => pushCustom({ port_3389: e.target.checked }, false)} /></div>
                <div className="toggle-row"><span>Unencrypted egress</span><input type="checkbox" checked={claims.unencrypted_egress} onChange={(e) => pushCustom({ unencrypted_egress: e.target.checked }, false)} /></div>
                <div className="section-kicker">Attested PCRs</div>
                <div className="field">
                  <div className="field-label">Kernel PCR1</div>
                  <select
                    className="select-input"
                    value={snap.policy_view.approved_pcr1_hex.some((h) => h.toLowerCase() === snap.policy_view.current_enclave_pcr1_hex.toLowerCase()) ? 'current' : snap.policy_view.deprecated_pcr1_hex.some((h) => h.toLowerCase() === snap.policy_view.current_enclave_pcr1_hex.toLowerCase()) ? 'stale' : 'unknown'}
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
                    <button type="button" className={snap.policy_view.expected_pcr0_hex.toLowerCase() === snap.policy_view.current_enclave_pcr0_hex.toLowerCase() ? 'active' : ''} onClick={() => pushCustom({ image_mode: 'good' }, false)}>Pinned EIF</button>
                    <button type="button" className={snap.policy_view.expected_pcr0_hex.toLowerCase() !== snap.policy_view.current_enclave_pcr0_hex.toLowerCase() ? 'active' : ''} onClick={() => pushCustom({ image_mode: 'tampered' }, false)}>Tampered EIF</button>
                  </div>
                </div>
                <label className="toggle-row"><span>Auto-run key request on change</span><input type="checkbox" checked={autoRun} onChange={(e) => setAutoRun(e.target.checked)} /></label>
                <div className="btn-row mt-12">
                  <button type="button" className="btn btn-primary btn-block" onClick={() => pushCustom({}, true)}>Request fresh key with these settings</button>
                </div>
              </div>
            )}
          </Card>

          <Card title="Continuous sessions" subtitle={`${snap.active_sessions.length} active · ${snap.consumed_nonces} nonces consumed`}>
            {snap.active_sessions.length === 0 ? (
              <p className="muted small" style={{ margin: 0 }}>No active sessions — run a scenario above to open one, then keep re-attesting it.</p>
            ) : (
              <div className="table-wrap mb-12">
                <table className="table">
                  <thead><tr><th>Session</th><th>Scope</th><th>Rev</th><th>Expires</th></tr></thead>
                  <tbody>
                    {snap.active_sessions.map((s) => (
                      <tr key={s.session_id} className={`row-click${snap.focus_session_id === s.session_id ? ' row-focus' : ''}`} onClick={() => setFocusSession(s.session_id)}>
                        <td className="td-mono">{s.session_id}<div className="tiny muted">{s.status} · click to focus</div></td>
                        <td><ScopeBadge scope={s.current_scope} />{s.consecutive_soft_failures > 0 && <div className="tiny" style={{ color: 'var(--warn-text)' }}>fails={s.consecutive_soft_failures}</div>}</td>
                        <td className="td-mono">{s.key_revision}</td>
                        <td className="td-mono" style={{ color: s.current_envelope_expires_at_ms - snap.now_ms < 15_000 ? 'var(--warn-text)' : undefined }}>{formatDuration(s.current_envelope_expires_at_ms - snap.now_ms)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <div className="btn-row">
              <button type="button" className="btn btn-sm btn-primary" onClick={() => doReattest()}>Re-attest focused</button>
              <button type="button" className="btn btn-sm" onClick={() => doTickAll(15_000, true)}>+15s & tick all</button>
              <button type="button" className="btn btn-sm btn-ghost" onClick={() => doTickAll(60_000, false)}>+60s clock only</button>
            </div>
            {snap.revoked_sessions_recent.length > 0 && (
              <details className="trace-group mt-12">
                <summary><span>Revoked sessions ({snap.revoked_sessions_recent.length})</span></summary>
                <div className="trace-body flex wrap gap-8">
                  {snap.revoked_sessions_recent.slice(0, 8).map((r) => <Tag key={r.session_id} tone="revoke">{r.session_id}</Tag>)}
                </div>
              </details>
            )}
          </Card>

          <Card title="Keys in enclave" subtitle="Secret DEKs stay in Rust memory — never in JSON snapshots">
            {snap.enclave.held_keys.length === 0 ? (
              <p className="muted small" style={{ margin: 0 }}>No unsealed keys resident right now.</p>
            ) : (
              snap.enclave.held_keys.map((k) => (
                <div key={k.session_id} className={`callout small mb-8${k.session_id === snap.focus_session_id ? ' callout-info' : ''}`}>
                  <div className="flex justify-between items-center"><span className="td-mono">{k.session_id}</span><ScopeBadge scope={k.scope} /></div>
                  <div className="tiny muted mt-8">rev {k.key_revision} · TTL {formatDuration(Math.max(0, k.expires_at_ms - snap.now_ms))} left · key commitment <code>{k.key_commitment_sha384_prefix}…</code></div>
                </div>
              ))
            )}
          </Card>
        </div>

        {/* RIGHT: decision hero + score + progressive evidence */}
        <div>
          <Card
            title="Broker decision"
            subtitle={resp ? `${resp.job_id} · ${formatClockTime(resp.issued_at_ms)}` : 'Pick a scenario above to see the live decision'}
            right={resp ? <DecisionBadge decision={resp.decision} big /> : undefined}
          >
            {!resp ? (
              <div className="callout callout-info small flex justify-between items-center wrap gap-8">
                <span>Every click runs real Rust crypto & policy compiled to WebAssembly in this tab.</span>
                <button type="button" className="btn btn-sm btn-primary" onClick={() => runSafely(setBanner, () => { api.applyPreset('clean'); applyActionResult(api.requestKey(null)); })}>
                  Run clean baseline →
                </button>
              </div>
            ) : (
              <>
                <div className="decision-hero">
                  <ScoreGauge score={resp.trust_score} size={116} />
                  <div className="decision-main">
                    <div className="badge-row small muted">
                      <span>Scope: <ScopeBadge scope={resp.scope} /></span>
                      <span>· Mode: <strong className="mono" style={{ color: resp.trust_mode === 'context-aware' ? 'var(--ok-text)' : 'var(--warn-text)' }}>{resp.trust_mode}</strong></span>
                      <span>· Posture: <strong>{resp.posture_used ? 'used' : 'ignored'}</strong></span>
                      {resp.down_scoped && <span className="plain-tone tone-warn">· down-scoped</span>}
                      {resp.session_probation && <span className="plain-tone tone-defer">· probation ({resp.grace_ticks_remaining})</span>}
                    </div>
                    <ul className="reasons-list">
                      {shownReasons.map((r, i) => <li key={i}>{r}</li>)}
                    </ul>
                    {resp.reasons.length > 2 && (
                      <button type="button" className="link-btn mt-8" onClick={() => setReasonsExpanded((v) => !v)}>
                        {reasonsExpanded ? 'Show less' : `Show all ${resp.reasons.length} reasons`}
                      </button>
                    )}
                    <div className="tiny muted mono mt-8">Codes: {resp.reason_codes.join(' · ')}</div>
                  </div>
                </div>

                {lastIngest?.error && <div className="ingest-strip ingest-err mt-12">Enclave rejected key ingest: {lastIngest.error}</div>}
                {lastIngest?.outcome && (
                  <div className={`ingest-strip mt-12${lastIngest.outcome.action === 'no_key_material_released' ? ' ingest-warn' : ''}`}>
                    <strong>Enclave:</strong> {lastIngest.outcome.detail}
                  </div>
                )}

                {resp.wrapped_key && (
                  <details className="trace-group mt-12" open={envelopeOpen} onToggle={(e) => setEnvelopeOpen((e.target as HTMLDetailsElement).open)}>
                    <summary>
                      <span>Key envelope · {resp.wrapped_key.kem} + {resp.wrapped_key.kdf} + {resp.wrapped_key.aead}</span>
                      <span className="muted tiny">expires in {resp.expires_at_ms ? formatDuration(resp.expires_at_ms - snap.now_ms) : '—'}</span>
                    </summary>
                    <div className="trace-body">
                      <HexBlock label="Authenticated ciphertext (inner scope governs; outer label is display-only)" hex={resp.wrapped_key.ciphertext_hex} previewLen={96} />
                      <p className="tiny muted" style={{ margin: 0 }}>Wrapped to quote public_key <code>{shortHex(resp.quote_report.decoded?.public_key_hex ?? '', 14, 6)}</code> · next re-attest in {formatDuration(resp.reattest_after_ms)}.</p>
                    </div>
                  </details>
                )}

                {resp.wrapped_key && (
                  <div className="btn-row mt-12">
                    <button type="button" className="btn btn-sm btn-primary" onClick={() => setTab('compute')}>Open in Compute →</button>
                    <button type="button" className="btn btn-sm" onClick={() => setTab('verifier')}>Offline Verifier</button>
                  </div>
                )}
              </>
            )}
          </Card>

          <Card
            title="Context score breakdown"
            subtitle="100 − risk penalties · release ≥ 85 · scoped 55–84 · below 55 defer"
            right={<Tag tone={previewSb.toxic_combination ? 'danger' : previewSb.score >= 85 ? 'ok' : previewSb.score >= 55 ? 'warn' : 'defer'}>{(resp?.score_breakdown ?? previewSb).score}/100</Tag>}
          >
            {(() => {
              const b = resp?.score_breakdown ?? previewSb;
              const legs = b.toxic_legs;
              return (
                <>
                  {b.factors.length === 0 ? (
                    <p className="small muted" style={{ margin: '0 0 10px' }}>No risk penalties — clean posture claims.</p>
                  ) : b.factors.map((f) => (
                    <div key={f.name} className="factor-row">
                      <div className="factor-top"><span className="factor-name">{f.name}</span><span className="factor-pen">−{f.penalty}</span></div>
                      <div className="factor-track"><div className="factor-fill" style={{ width: `${Math.min(100, f.penalty * 2)}%` }} /></div>
                      <div className="tiny muted" style={{ marginTop: 2 }}>{f.detail}</div>
                    </div>
                  ))}
                  <div className="legs-row">
                    <div className={`leg-box ${legs.internet_exposed ? 'leg-on' : 'leg-off'}`}><span className="leg-dot">{legs.internet_exposed ? '●' : '○'}</span>Internet exposed</div>
                    <div className={`leg-box ${legs.critical_kev ? 'leg-on' : 'leg-off'}`}><span className="leg-dot">{legs.critical_kev ? '●' : '○'}</span>Critical KEV</div>
                    <div className={`leg-box ${legs.admin_iam ? 'leg-on' : 'leg-off'}`}><span className="leg-dot">{legs.admin_iam ? '●' : '○'}</span>Admin IAM</div>
                  </div>
                </>
              );
            })()}
          </Card>

          {resp && (
            <Card title="Evidence checks" subtitle={resp.quote_report.summary_reason}>
              <details className="trace-group">
                <summary>
                  <span>Verification trace · {passedChecks}/{allChecks.length} checks passed</span>
                  <Tag tone={allChecks.every((c) => c.passed) ? 'ok' : 'danger'}>{allChecks.every((c) => c.passed) ? 'all passed' : `${allChecks.length - passedChecks} failed`}</Tag>
                </summary>
                <div className="trace-body">
                  <div className={`callout ${resp.posture_binding_check.passed ? 'callout-info' : 'callout-danger'} small mb-12`}>
                    <div className="flex justify-between items-center wrap gap-8"><strong>Cross-domain binding (A10)</strong><Tag tone={resp.posture_binding_check.passed ? 'ok' : 'danger'}>{resp.posture_binding_check.passed ? 'Bound' : 'Mismatch'}</Tag></div>
                    <div className="tiny mt-8">{resp.posture_binding_check.detail}</div>
                    {isR1 && <div className="tiny muted mt-8">Posture <code>module_id</code> and <code>PCR3</code> must equal quote’s — blocks splicing a neighbor’s clean posture.</div>}
                  </div>
                  <details className="trace-group" open>
                    <summary><span>Enclave quote ({resp.quote_report.checks.length})</span><Tag tone={resp.quote_report.hard_gates_ok ? 'ok' : 'danger'}>{resp.quote_report.hard_gates_ok ? 'verified' : 'failed'}</Tag></summary>
                    <div className="trace-body"><div className="check-list">{resp.quote_report.checks.map((c, i) => <CheckRow key={`${c.id}-${i}`} check={c} compact />)}</div></div>
                  </details>
                  <details className="trace-group">
                    <summary><span>Posture attestation ({resp.posture_report.checks.length})</span><Tag tone={resp.posture_report.hard_gates_ok ? 'ok' : 'danger'}>{resp.posture_report.hard_gates_ok ? 'verified' : 'rejected'}</Tag></summary>
                    <div className="trace-body"><div className="check-list">{resp.posture_report.checks.map((c, i) => <CheckRow key={`${c.id}-${i}`} check={c} compact />)}</div></div>
                  </details>
                  {resp.quote_report.decoded && <HexBlock label="Pinned root SHA-384 fingerprint (not AWS hardware root)" hex={resp.quote_report.trust_anchor.root_sha384} previewLen={64} />}
                </div>
              </details>
            </Card>
          )}

          <Card title="Trust score history" subtitle="Scored events against 85 / 55 thresholds">
            <TimelineChart entries={snap.timeline} />
            <details className="trace-group mt-12" open={eventsOpen} onToggle={(e) => setEventsOpen((e.target as HTMLDetailsElement).open)}>
              <summary><span>Event log ({snap.timeline.length})</span></summary>
              <div className="trace-body">
                {snap.timeline.slice(-10).reverse().map((t) => {
                  const m = decisionMeta(t.decision);
                  return (
                    <div key={t.seq} className="toggle-row" style={{ padding: '5px 0' }}>
                      <span className="small"><span className="muted tiny">#{t.seq} {formatClockTime(t.at_ms).slice(0, 8)}</span> · {t.label}</span>
                      <Tag tone={m.tone}>{t.score != null ? `${m.short} (${t.score})` : t.decision}</Tag>
                    </div>
                  );
                })}
              </div>
            </details>
          </Card>
        </div>
      </div>
    </div>
  );
}
