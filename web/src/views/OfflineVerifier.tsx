import React, { useEffect, useRef, useState } from 'react';
import { runSafely, useLab } from '../context';
import type { BundleVerificationReport, SampleBundleItem } from '../types';
import { Card, CheckRow, Tag } from '../components/ui';
import { downloadJson } from '../wasm/bridge';

export function OfflineVerifier() {
  const { api, snap, setBanner, handoff } = useLab();
  const [samples, setSamples] = useState<SampleBundleItem[] | null>(null);
  const [text, setText] = useState('');
  const [label, setLabel] = useState('No bundle loaded');
  const [report, setReport] = useState<BundleVerificationReport | null>(null);
  const [sampleResults, setSampleResults] = useState<Record<string, boolean>>({});
  const [activeSample, setActiveSample] = useState<string | null>(null);
  const [atNow, setAtNow] = useState(false);
  const [useCustomPolicy, setUseCustomPolicy] = useState(false);
  const [policyText, setPolicyText] = useState(() => JSON.stringify(snap.policy_view.quote_policy, null, 2));
  const [drag, setDrag] = useState(false);
  const fileRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    runSafely(setBanner, () => {
      const s = api.sampleBundles();
      setSamples(s);
    });
  }, [api, setBanner]);

  const runVerify = (jsonText: string, policyOverride?: string | null, atNowFlag?: boolean, showBanner = false) => {
    return runSafely<BundleVerificationReport>(setBanner, () => {
      const rep = api.verifyBundle(
        jsonText,
        (policyOverride ?? (useCustomPolicy ? policyText : null)) || null,
        atNowFlag ?? atNow
      );
      setReport(rep);
      if (showBanner) {
        setBanner({
          kind: rep.valid ? 'ok' : 'info',
          text: rep.valid ? 'Bundle verified offline inside WASM — all checks passed.' : `Bundle verification failed as expected: ${rep.summary}`,
        });
      }
      return rep;
    });
  };

  // Handle handoff bundles coming from Sealed Compute
  useEffect(() => {
    if (handoff) {
      setText(handoff.json);
      setLabel(handoff.label);
      setActiveSample(null);
      runVerify(handoff.json, null, atNow, true);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [handoff?.nonce]);

  const pickSample = (s: SampleBundleItem) => {
    const js = JSON.stringify(s.bundle, null, 2);
    setText(js);
    setLabel(s.label);
    setActiveSample(s.label);
    const rep = runVerify(js, null, atNow);
    if (rep) {
      setSampleResults((prev) => ({ ...prev, [s.label]: rep.valid }));
      setBanner({
        kind: rep.valid === s.expected_valid ? 'ok' : 'error',
        text:
          rep.valid === s.expected_valid
            ? `Sample result matched expectation (${rep.valid ? 'VALID' : 'INVALID'}): ${s.label}`
            : `Unexpected result: sample expected valid=${s.expected_valid}, got ${rep.valid}`,
      });
    }
  };

  const onFile = (file: File) => {
    file
      .text()
      .then((content) => {
        setText(content);
        setLabel(file.name);
        setActiveSample(null);
        runVerify(content, null, atNow);
      })
      .catch((e) => setBanner({ kind: 'error', text: `Cannot read file: ${e.message}` }));
  };

  const tamperScope = () => {
    try {
      const obj = JSON.parse(text);
      obj.scope = obj.scope === 'FullRaw' ? 'AggregateOnly' : 'FullRaw';
      obj.decision = obj.scope === 'FullRaw' ? 'release' : 'release-scoped';
      const next = JSON.stringify(obj, null, 2);
      setText(next);
      setLabel(label + ' [scope tampered]');
      runVerify(next, null, atNow);
      setBanner({ kind: 'info', text: `Flipped scope label to ${obj.scope} in JSON editor and re-verified — preimage includes scope, so ECDSA signature must fail.` });
    } catch (e) {
      setBanner({ kind: 'error', text: `Editor JSON is not valid JSON: ${(e as Error).message}` });
    }
  };

  const tamperSalary = () => {
    try {
      const obj = JSON.parse(text);
      const rj = obj.result_json;
      if (Array.isArray(rj?.rows) && rj.rows.length > 0) {
        rj.rows[0].base_salary = 99999999;
      } else if (rj?.aggregates) {
        rj.aggregates.mean_base_salary = 99999999;
      } else {
        throw new Error('No rows or aggregates field found in result_json to tamper');
      }
      const next = JSON.stringify(obj, null, 2);
      setText(next);
      setLabel(label + ' [salary tampered]');
      runVerify(next, null, atNow);
      setBanner({ kind: 'info', text: 'Inflated a salary figure in result_json display field and re-verified — signed result bytes digest / result signature must reject.' });
    } catch (e) {
      setBanner({ kind: 'error', text: `Tamper failed: ${(e as Error).message}` });
    }
  };

  const nonQuoteChecks = report?.checks.filter((c) => !c.label.startsWith('[quote]')) ?? [];
  const qChecks = report?.checks.filter((c) => c.label.startsWith('[quote]')) ?? [];

  return (
    <div>
      <div className="disclaimer-strip">
        <span>
          <strong>100% local verification in your browser.</strong> This page calls Rust&apos;s <code>attest::bundle::verify_bundle_from_json</code> compiled to WebAssembly.
          No bundle bytes are uploaded anywhere — you can disconnect from the internet and still verify third-party result bundles.
          Root trust comes from the verifier&apos;s pinned root certificate (simulated Dev NSM Root CA, not AWS hardware).
        </span>
      </div>

      <Card title="Sample bundle gallery" subtitle="3 genuine broker-issued bundles (including AggregateOnly scoped and quote-only fallback) + 4 attack-tampered bundles">
        {!samples ? (
          <p className="muted small">Generating sample bundles in WASM…</p>
        ) : (
          <div className="grid-3">
            {samples.map((s) => {
              const res = sampleResults[s.label];
              return (
                <button
                  key={s.label}
                  type="button"
                  className={`sample-chip${activeSample === s.label ? ' active' : ''}`}
                  onClick={() => pickSample(s)}
                >
                  <div style={{ fontSize: 12.5, fontWeight: 700, color: 'var(--text-0)', lineHeight: 1.35, marginBottom: 6 }}>{s.label}</div>
                  <div className="tiny muted">{s.description}</div>
                  <div className="tiny mt-8" style={{ color: res == null ? 'var(--text-3)' : res ? 'var(--ok-text)' : 'var(--danger-text)', fontWeight: res == null ? 500 : 700 }}>
                    {res == null ? (s.expected_valid ? 'Expected: passes offline check' : 'Expected: fails offline check') : `Last check: ${res ? 'VALID (matches)' : 'INVALID (matches)'}`}
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </Card>

      <div className="compute-layout">
        <div>
          <Card
            title="Bundle JSON input"
            subtitle={label}
            right={
              <div className="btn-row">
                <button type="button" className="btn btn-sm" onClick={() => runVerify(text, null, atNow, true)}>Re-verify editor JSON</button>
                <button
                  type="button"
                  className="btn btn-sm btn-ghost"
                  disabled={!text}
                  onClick={() => downloadJson('downloaded-bundle.json', text)}
                >
                  Download
                </button>
              </div>
            }
          >
            <div
              className={`dropzone${drag ? ' dragover' : ''}`}
              onDragOver={(e) => { e.preventDefault(); setDrag(true); }}
              onDragLeave={() => setDrag(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDrag(false);
                const f = e.dataTransfer.files?.[0];
                if (f) onFile(f);
              }}
              onClick={() => fileRef.current?.click()}
            >
              <strong>Drop a downloaded bundle .json file here</strong> or click to browse from disk
              <input ref={fileRef} type="file" accept=".json,application/json" style={{ display: 'none' }} onChange={(e) => { const f = e.target.files?.[0]; if (f) onFile(f); e.target.value = ''; }} />
            </div>

            <div className="btn-row mt-12 mb-8">
              <span className="tiny muted">Live attack demo:</span>
              <button type="button" className="btn btn-sm btn-danger" disabled={!text} onClick={tamperScope}>Flip scope label</button>
              <button type="button" className="btn btn-sm btn-danger" disabled={!text} onClick={tamperSalary}>Inflate salary</button>
            </div>

            <textarea
              className="mono-textarea"
              rows={14}
              value={text}
              placeholder='Paste an AttestationBundle JSON here, drop a file above, or click a sample card…'
              onChange={(e) => setText(e.target.value)}
              spellCheck={false}
            />

            <div className="toggle-row mt-8">
              <div>
                <div>Strict current-clock freshness</div>
                <div className="tiny muted">Check quote timestamp age at current virtual clock ({formatClockLabel(snap.now_ms)}) instead of at key release time</div>
              </div>
              <input type="checkbox" checked={atNow} onChange={(e) => { setAtNow(e.target.checked); runVerify(text, null, e.target.checked); }} />
            </div>

            <details className="trace-group mt-12">
              <summary>
                <span>Advanced: QuotePolicy override</span>
                <label className="tiny" onClick={(e) => e.stopPropagation()} style={{ color: useCustomPolicy ? 'var(--sky)' : 'var(--text-2)' }}>
                  <input type="checkbox" checked={useCustomPolicy} onChange={(e) => setUseCustomPolicy(e.target.checked)} style={{ marginRight: 5 }} />
                  use custom policy
                </label>
              </summary>
              <div className="trace-body">
                <p className="tiny muted">Edit pins (e.g. <code>expected_pcr0_hex</code> or <code>max_quote_age_ms</code>) and re-verify with a custom policy JSON.</p>
                <textarea className="mono-textarea" rows={10} value={policyText} onChange={(e) => setPolicyText(e.target.value)} spellCheck={false} />
                <div className="btn-row mt-8">
                  <button type="button" className="btn btn-sm btn-ghost" onClick={() => { setPolicyText(JSON.stringify(snap.policy_view.quote_policy, null, 2)); }}>
                    Reset to default policy
                  </button>
                  <button type="button" className="btn btn-sm btn-primary" onClick={() => { setUseCustomPolicy(true); runVerify(text, policyText, atNow); }}>
                    Verify with policy above
                  </button>
                </div>
              </div>
            </details>

            <div className="section-kicker">Verify from terminal (identical Rust code)</div>
            <div className="code-box" style={{ whiteSpace: 'pre-wrap', fontSize: 11 }}>
{`cargo run -p pc-cli -- verify-bundle \\
  --bundle fixtures/bundles/valid-full-raw.bundle.json \\
  --policy fixtures/policies/quote-policy.json

# Exit code 0 = VALID, exit code 1 = INVALID`}
            </div>
            <p className="tiny muted">Committed sample bundles live in <code>fixtures/bundles/</code> in this repo — downloadable from GitHub and verifiable in this tab or via <code>pc-cli</code>.</p>
          </Card>
        </div>

        <div>
          <Card
            title="Third-party offline verification report"
            subtitle={label}
            right={report ? <strong className={`plain-tone ${report.valid ? 'tone-ok' : 'tone-danger'}`} style={{ fontSize: 13 }}>{report.valid ? 'Verification passed' : 'Verification failed'}</strong> : undefined}
          >
            {!report ? (
              <p className="muted">Select a sample bundle or drop a bundle JSON to run offline verification.</p>
            ) : (
              <div>
                <div className={`callout ${report.valid ? 'callout-ok' : 'callout-danger'} mb-12`}>
                  <div className="flex items-center justify-between wrap gap-8 mb-8">
                    <strong style={{ fontSize: 18, color: report.valid ? 'var(--ok-text)' : 'var(--danger-text)' }}>
                      {report.valid ? '✓ BUNDLE VALID OFFLINE' : '✕ BUNDLE REJECTED'}
                    </strong>
                    <span className="small muted">Scope: <strong className="mono" style={{ color: 'var(--text-0)' }}>{report.scope ?? '—'}</strong> · Trust mode: <strong className="mono" style={{ color: report.trust_mode === 'context-aware' ? 'var(--ok-text)' : 'var(--warn-text)' }}>{report.trust_mode ?? '—'}</strong></span>
                  </div>
                  <div>{report.summary}</div>
                </div>

                {report.valid && report.trust_mode === 'quote-only-fallback' && (
                  <div className="callout callout-warn small mb-12">
                    <strong>Important assurance distinction:</strong> this bundle is cryptographically authentic and signed by the pinned enclave key, <em>but</em> it was released under <code>quote-only-fallback</code> (malicious-provider R2 regime). Environment posture was <strong>not</strong> verified by policy. Offline verifiers inspect <code>trust_mode</code> to calibrate trust.
                  </div>
                )}

                <div className="section-kicker" style={{ marginTop: 4 }}>Result & scope binding checks</div>
                <div className="check-list mb-12">
                  {nonQuoteChecks.map((c, i) => <CheckRow key={`${c.id}-${i}`} check={c} />)}
                  {nonQuoteChecks.length === 0 && <p className="tiny muted">Quote gate failed before result checks ran — expand quote checks below to see failing step.</p>}
                </div>

                <details className="trace-group">
                  <summary>
                    <span>Embedded quote chain / signature / PCR checks ({qChecks.length})</span>
                    <Tag tone={qChecks.every((c) => c.passed) ? 'ok' : 'danger'}>
                      {qChecks.filter((c) => c.passed).length}/{qChecks.length} pass
                    </Tag>
                  </summary>
                  <div className="trace-body">
                    <div className="check-list">
                      {qChecks.map((c, i) => <CheckRow key={`${c.id}-${i}`} check={c} />)}
                    </div>
                  </div>
                </details>

                {report.result_json != null && (
                  <div className="mt-12">
                    <div className="section-kicker">Signed result_json payload</div>
                    <div className="code-box" style={{ maxHeight: 320, overflow: 'auto' }}>
                      {JSON.stringify(report.result_json, null, 2)}
                    </div>
                  </div>
                )}
              </div>
            )}
          </Card>
        </div>
      </div>
    </div>
  );
}

function formatClockLabel(ms: number): string {
  return new Date(ms).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}
