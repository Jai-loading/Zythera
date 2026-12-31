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
    window.setTimeout(() => {
      const t0 = performance.now();
      try {
        setWasmRep(api.runWasmBenchmarks());
        setElapsedMs(performance.now() - t0);
        setBanner({ kind: 'ok', text: 'Live WebAssembly benchmark completed in your browser engine.' });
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
  const maxMean = Math.max(...nativeBench.latency.map((x) => x.mean_us));

  return (
    <div>
      {/* Lead with the headline result */}
      <div className="grid-3">
        {gSummary.map((g, idx) => {
          const pct = g.hostile_raw_key_block_rate * 100;
          const col = idx === 0 ? '#64748b' : idx === 1 ? '#0284c7' : '#16a34a';
          return (
            <div key={g.gate} className="kpi-card" style={{ padding: '18px 20px' }}>
              <div className="tiny muted" style={{ marginBottom: 6 }}>
                {idx === 0 ? 'G0 · Naive launch quote' : idx === 1 ? 'G1 · Strict quote-only' : 'G2 · Thread-A broker'}
              </div>
              <div className="kpi-val" style={{ color: col, fontSize: 38 }}>{pct.toFixed(0)}%</div>
              <div className="kpi-sub mt-8">hostile scenarios with FullRaw blocked ({g.raw_key_leak_confusion.true_negatives_blocked_hostile}/{g.hostile_count})</div>
              <div className="factor-track mt-8" style={{ height: 8 }}><div className="factor-fill" style={{ width: `${pct}%`, background: col }} /></div>
            </div>
          );
        })}
      </div>

      <Card title="Live WASM benchmark in this browser" subtitle="Real Rust crypto timed here — does not touch your interactive session">
        <div className="btn-row">
          <button type="button" className="btn btn-primary" disabled={running} onClick={runWasm}>
            {running ? 'Running…' : '▶ Run live WASM benchmark'}
          </button>
          {wasmRep && !running && <span className="muted small">Batched <code>Date.now()</code> timing · total {formatDec((elapsedMs ?? 0) / 1000, 2)}s · {wasmRep.series.length} series</span>}
        </div>
        {wasmRep && !running && (
          <div className="table-wrap mt-12">
            <table className="table">
              <thead><tr><th>Operation</th><th className="td-num">WASM mean (ms)</th><th className="td-num">WASM p95 (ms)</th><th className="td-num">Native release mean (ms)</th></tr></thead>
              <tbody>
                {wasmRep.series.map((s) => (
                  <tr key={s.name}>
                    <td><strong>{s.name}</strong><div className="tiny muted">{s.description}</div></td>
                    <td className="td-num">{s.mean_ms.toFixed(3)}</td>
                    <td className="td-num">{s.p95_ms.toFixed(3)}</td>
                    <td className="td-num">{nativeToWasmMap[s.name] ? nativeLat[nativeToWasmMap[s.name]].toFixed(3) : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card title="Native release latency" subtitle={`${nativeBench.iterations_per_latency_test} iterations + ${nativeBench.warmup_iterations} warmup · cargo run --release`}>
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Stage</th><th className="td-num">Mean (ms)</th><th className="td-num">p95 (ms)</th><th style={{ width: 180 }}>Relative</th></tr></thead>
            <tbody>
              {nativeBench.latency.map((l) => (
                <tr key={l.component}>
                  <td className="td-mono">{l.component}</td>
                  <td className="td-num">{(l.mean_us / 1000).toFixed(3)}</td>
                  <td className="td-num">{(l.p95_us / 1000).toFixed(3)}</td>
                  <td><div className="factor-track" style={{ marginTop: 4 }}><div className="factor-fill" style={{ width: `${Math.max(0.8, (l.mean_us / maxMean) * 100)}%`, background: l.component.includes('policy') ? '#0284c7' : 'linear-gradient(90deg,#0ea5e9,#6366f1)' }} /></div></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      <details className="trace-group">
        <summary><span>Per-scenario gate outcomes ({nativeBench.static_scenarios.length} scenarios)</span><span className="muted tiny">expand for table</span></summary>
        <div className="trace-body">
          <p className="tiny muted">Cells show whether each gate releases FullRaw on a scenario labeled safe (yes) or unsafe (no) for raw access. Green = correct outcome, red = unexpected.</p>
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Scenario</th><th>FullRaw safe?</th><th>G0</th><th>G1</th><th>G2</th></tr></thead>
              <tbody>
                {nativeBench.static_scenarios.map((s) => {
                  const labelGate = (released: boolean) => {
                    const isBad = released !== s.raw_key_should_be_released;
                    return <span style={{ color: isBad ? 'var(--danger-text)' : 'var(--ok-text)', fontWeight: 650 }}>{released ? 'Releases' : 'Blocks'}</span>;
                  };
                  return (
                    <tr key={s.scenario_id}>
                      <td><div className="td-mono">{s.scenario_id}</div><div className="tiny muted">{s.description}</div></td>
                      <td className="small muted">{s.raw_key_should_be_released ? 'Yes' : 'No'}</td>
                      <td>{labelGate(s.g0_decision_fullraw_released)}</td>
                      <td>{labelGate(s.g1_decision_fullraw_released)}</td>
                      <td><span style={{ color: s.g2_fullraw_released === s.raw_key_should_be_released ? 'var(--ok-text)' : 'var(--danger-text)', fontWeight: 650 }}>{s.g2_decision}{s.g2_scope ? ` · ${s.g2_scope}` : ''}</span></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      </details>

      <details className="trace-group">
        <summary><span>Continuous re-attestation outcomes ({nativeBench.continuous_sessions.length} sessions)</span><span className="muted tiny">expand for table</span></summary>
        <div className="trace-body">
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Scenario</th><th>Tick 1</th><th>Tick 2</th><th>Active after</th></tr></thead>
              <tbody>
                {nativeBench.continuous_sessions.map((c) => (
                  <tr key={c.scenario}>
                    <td>{c.scenario}</td>
                    <td><span className="plain-tone tone-ok">{c.tick_1_decision}{c.tick_1_scope ? ` · ${c.tick_1_scope}` : ''}</span></td>
                    <td><span className="plain-tone tone-defer">{c.tick_2_decision}{c.tick_2_scope ? ` · ${c.tick_2_scope}` : ''}</span></td>
                    <td>{c.session_still_in_active_table ? 'yes' : 'no'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </details>

      <p className="tiny muted">Measured data: <code>eval/benchmarks.json</code> · <code>docs/evaluation-results.md</code> · limitations and methodology there and in <button type="button" className="link-btn" onClick={() => { window.history.pushState({}, '', '/viva'); window.dispatchEvent(new PopStateEvent('popstate')); }}>/viva</button>.</p>
    </div>
  );
}
