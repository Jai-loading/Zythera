import React, { useState } from 'react';
import nativeBench from '../data/benchmarks.json';
import { runSafely, useLab } from '../context';
import type { WasmBenchReport } from '../types';
import { Card, Tag } from '../components/ui';
import { formatDec } from '../utils/format';

export function Benchmarks() {
  const { api, setBanner } = useLab();
  const [wasmRep, setWasmRep] = useState<WasmBenchReport | null>(null);
  const [running, setRunning] = useState(false);
  const [elapsedMs, setElapsedMs] = useState<number | null>(null);

  const runWasm = () => {
    setRunning(true);
    // Let React paint the loading state before synchronous WASM benchmark loop runs
    window.setTimeout(() => {
      const t0 = performance.now();
      try {
        const r = api.runWasmBenchmarks();
        setWasmRep(r);
        setElapsedMs(performance.now() - t0);
        setBanner({ kind: 'ok', text: 'Live WebAssembly benchmark completed in your browser engine (measured real Rust crypto in WASM).' });
      } catch (e) {
        setBanner({ kind: 'error', text: (e as Error).message });
      } finally {
        setRunning(false);
      }
    }, 40);
  };

  const nativeLat: Record<string, number> = {};
  for (const l of nativeBench.latency) nativeLat[l.component] = l.mean_us / 1000.0;

  const nativeToWasmMap: Record<string, string> = {
    'WASM ES384 COSE signature verify': 'es384_cose_signature_verify',
    'WASM full quote verify': 'quote_verify_full',
    'WASM full posture verify': 'posture_verify_full',
    'WASM broker key-release gate': 'broker_request_key_release',
    'WASM offline bundle verify': '',
  };

  const gSummary = nativeBench.gate_summaries;

  return (
    <div>
      <Card
        title="Measured native release benchmarks"
        subtitle={`${nativeBench.iterations_per_latency_test} iterations + ${nativeBench.warmup_iterations} warmup per series · ${nativeBench.profile_note.split('.')[0]}`}
        right={<span className="small muted">Measured output of <code>pc-cli bench</code></span>}
      >
        <div className="callout callout-info small mb-12">{nativeBench.clock_semantics_note}</div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Component / stage</th>
                <th className="td-num">Mean (ms)</th>
                <th className="td-num">p50 (ms)</th>
                <th className="td-num">p95 (ms)</th>
                <th className="td-num">p99 (ms)</th>
                <th style={{ width: 190 }}>Relative bar</th>
              </tr>
            </thead>
            <tbody>
              {nativeBench.latency.map((l) => {
                const maxMean = Math.max(...nativeBench.latency.map((x) => x.mean_us));
                const pct = (l.mean_us / maxMean) * 100;
                return (
                  <tr key={l.component}>
                    <td>
                      <div className="td-mono" style={{ color: 'var(--text-0)' }}>{l.component}</div>
                      <div className="tiny muted">{l.description}</div>
                    </td>
                    <td className="td-num">{(l.mean_us / 1000).toFixed(3)}</td>
                    <td className="td-num">{(l.p50_us / 1000).toFixed(3)}</td>
                    <td className="td-num">{(l.p95_us / 1000).toFixed(3)}</td>
                    <td className="td-num">{(l.p99_us / 1000).toFixed(3)}</td>
                    <td>
                      <div className="factor-track" style={{ marginTop: 4 }}>
                        <div className="factor-fill" style={{ width: `${Math.max(0.8, pct)}%`, background: l.component.includes('policy') ? '#0284c7' : 'linear-gradient(90deg,#0ea5e9,#6366f1)' }} />
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <p className="tiny muted mt-8">
          Source files in repo: <code>eval/benchmarks.json</code> and <code>docs/evaluation-results.md</code> — regenerated deterministically by <code>cargo run --release -p pc-cli -- bench</code>.
        </p>
      </Card>

      <div className="grid-2">
        <Card title="Three-gate FullRaw block comparison" subtitle="Hostile scenarios correctly denied FullRaw raw-data keys (higher = better)">
          <div className="check-list mb-12">
            {gSummary.map((g, idx) => {
              const pct = g.hostile_raw_key_block_rate * 100;
              const col = idx === 0 ? '#64748b' : idx === 1 ? '#0284c7' : '#16a34a';
              return (
                <div key={g.gate} className="callout small">
                  <div className="flex justify-between items-center mb-8">
                    <strong>{g.gate}</strong>
                    <span className="td-mono" style={{ color: col, fontWeight: 700, fontSize: 15 }}>{pct.toFixed(1)}%</span>
                  </div>
                  <div className="factor-track">
                    <div className="factor-fill" style={{ width: `${pct}%`, background: col }} />
                  </div>
                  <div className="tiny muted mt-8">
                    Leaked FullRaw on hostile scenarios: <strong>{g.hostile_fullraw_released}/{g.hostile_count}</strong> · benign FullRaw false denial: <strong>{(g.benign_fullraw_false_denial_rate * 100).toFixed(1)}%</strong>
                  </div>
                </div>
              );
            })}
          </div>
          <p className="tiny muted">
            We include a <strong>strong</strong> quote-only baseline (G1: chain + signature + nonce + timestamp + PCR0 + TCB floor). G1 already beats naive G0 by 2× — Thread-A broker&apos;s added value is blocking environmental, cross-host splicing and stateful replay attacks that pure quote verification cannot see.
          </p>
        </Card>

        <Card title="Confusion matrices" subtitle="Positive class = FullRaw key released">
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Gate</th>
                  <th className="td-num">TP benign full</th>
                  <th className="td-num">FP benign denied</th>
                  <th className="td-num">FN leaked hostile</th>
                  <th className="td-num">TN blocked hostile</th>
                </tr>
              </thead>
              <tbody>
                {gSummary.map((g) => {
                  const c = g.raw_key_leak_confusion;
                  return (
                    <tr key={g.gate}>
                      <td>{g.gate.split(' (')[0]}</td>
                      <td className="td-num">{c.true_positives_benign_full}</td>
                      <td className="td-num">{c.false_positives_benign_denied_full}</td>
                      <td className="td-num" style={{ color: c.false_negatives_leaked_key > 0 ? 'var(--danger-text)' : 'var(--ok-text)', fontWeight: 700 }}>{c.false_negatives_leaked_key}</td>
                      <td className="td-num">{c.true_negatives_blocked_hostile}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <div className="callout callout-warn small mt-12">
            <strong>Limitation stated up front:</strong> {nativeBench.static_scenarios.length} static scenarios are designed by us with ground-truth labels derived from our threat rationale. They show mechanism behavior without strawman baselines, not field-wide statistical prevalence.
          </div>
        </Card>
      </div>

      <Card title="Per-scenario gate outcomes" subtitle="Gate cells are colored green when they produce the expected FullRaw outcome on that scenario, red when they leak or withhold unexpectedly.">
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Scenario</th>
                <th>Raw FullRaw appropriate?</th>
                <th>G0 naive</th>
                <th>G1 strict quote-only</th>
                <th>G2 Thread-A decision</th>
              </tr>
            </thead>
            <tbody>
              {nativeBench.static_scenarios.map((s) => {
                const labelGate = (released: boolean) => {
                  const isBad = released !== s.raw_key_should_be_released;
                  const txt = released ? 'Releases FullRaw' : 'Blocks FullRaw';
                  return <span style={{ color: isBad ? 'var(--danger-text)' : 'var(--ok-text)', fontWeight: 650 }}>{txt}</span>;
                };
                return (
                  <tr key={s.scenario_id}>
                    <td>
                      <div className="td-mono" style={{ color: 'var(--text-0)' }}>{s.scenario_id}</div>
                      <div className="tiny muted">{s.description}</div>
                    </td>
                    <td><span className="small muted">{s.raw_key_should_be_released ? 'Yes' : 'No'}</span></td>
                    <td>{labelGate(s.g0_decision_fullraw_released)}</td>
                    <td>{labelGate(s.g1_decision_fullraw_released)}</td>
                    <td>
<span style={{ color: s.g2_fullraw_released === s.raw_key_should_be_released ? 'var(--ok-text)' : 'var(--danger-text)', fontWeight: 650 }}>{s.g2_decision}{s.g2_scope ? ` · ${s.g2_scope}` : ' · no key'}</span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Card>

      <Card title="Continuous re-attestation outcomes (measured)" subtitle="Sessions starting with clean FullRaw release, then re-attested under drift">
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Scenario</th>
                <th>Tick 1</th>
                <th>Tick 2</th>
                <th>Active after</th>
                <th>Takeaway</th>
              </tr>
            </thead>
            <tbody>
              {nativeBench.continuous_sessions.map((c) => (
                <tr key={c.scenario}>
                  <td>{c.scenario}</td>
                  <td><Tag tone={c.tick_1_decision === 'release' ? 'ok' : c.tick_1_decision === 'release-scoped' ? 'warn' : c.tick_1_decision === 'revoke' ? 'revoke' : 'defer'}>{c.tick_1_decision}{c.tick_1_scope ? ` (${c.tick_1_scope})` : ''}</Tag></td>
                  <td><Tag tone={c.tick_2_decision === 'release' ? 'ok' : c.tick_2_decision === 'release-scoped' ? 'warn' : c.tick_2_decision === 'revoke' ? 'revoke' : 'defer'}>{c.tick_2_decision}{c.tick_2_scope ? ` (${c.tick_2_scope})` : ''}</Tag></td>
                  <td>{c.session_still_in_active_table ? 'yes' : 'no'}</td>
                  <td className="tiny muted">{c.observation}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      <Card
        title="Run live WASM benchmarks in your browser"
        subtitle="Executes the compiled Rust verifier/broker in WebAssembly right here (does not touch your interactive session state)"
        right={
          <button type="button" className="btn btn-primary" disabled={running} onClick={runWasm}>
            {running ? 'Running WASM crypto benchmarks…' : '▶ Run live WASM benchmark'}
          </button>
        }
      >
        {running && (
          <div className="flex items-center gap-8 small muted">
            <div className="spinner" style={{ width: 20, height: 20, borderWidth: 2 }} />
            Measuring real ES384, X.509 chain and broker gate calls in WebAssembly…
          </div>
        )}
        {wasmRep && !running && (
          <div>
            <div className="flex justify-between items-center wrap gap-8 mb-8">
              <span className="small muted">Runtime: <strong>{wasmRep.runtime}</strong> · total harness time {formatDec((elapsedMs ?? 0) / 1000, 2)} s</span>
              <Tag tone="warn">JS Date.now() batched timing</Tag>
            </div>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>WASM benchmark</th>
                    <th className="td-num">WASM mean (ms)</th>
                    <th className="td-num">WASM p50 (ms)</th>
                    <th className="td-num">WASM p95 (ms)</th>
                    <th className="td-num">Native release mean (ms, reference)</th>
                  </tr>
                </thead>
                <tbody>
                  {wasmRep.series.map((s) => {
                    const nativeKey = nativeToWasmMap[s.name] ?? '';
                    return (
                      <tr key={s.name}>
                        <td>
                          <div style={{ color: 'var(--text-0)' }}>{s.name}</div>
                          <div className="tiny muted">{s.description}</div>
                        </td>
                        <td className="td-num">{s.mean_ms.toFixed(3)}</td>
                        <td className="td-num">{s.p50_ms.toFixed(3)}</td>
                        <td className="td-num">{s.p95_ms.toFixed(3)}</td>
                        <td className="td-num">{nativeKey ? nativeLat[nativeKey].toFixed(3) : '—'}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <p className="tiny muted mt-8">{wasmRep.methodology}</p>
            <p className="tiny muted">{wasmRep.note}</p>
          </div>
        )}
      </Card>
    </div>
  );
}
