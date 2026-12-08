import React, { useEffect, useState } from 'react';
import { getLabApi, type LabApi } from './wasm/bridge';
import type { Snapshot } from './types';
import { LabProvider, useLab, type TabKey } from './context';
import { formatUtc } from './utils/format';
import { ThreatLab } from './views/ThreatLab';
import { SealedCompute } from './views/SealedCompute';
import { OfflineVerifier } from './views/OfflineVerifier';
import { GraphAndThreatModel } from './views/GraphAndThreatModel';
import { Benchmarks } from './views/Benchmarks';
import { Faq } from './views/Faq';

const TABS: { key: TabKey; label: string }[] = [
  { key: 'lab', label: 'Live Threat Lab' },
  { key: 'compute', label: 'Sealed Compute' },
  { key: 'verifier', label: 'Offline Verifier' },
  { key: 'graph', label: 'Security Graph & Model' },
  { key: 'bench', label: 'Evaluation' },
  { key: 'faq', label: 'Viva & Docs' },
];

function LogoSvg() {
  return (
    <svg className="brand-logo" viewBox="0 0 64 64" aria-hidden>
      <rect width="64" height="64" rx="14" fill="#0d1528" stroke="rgba(56,189,248,0.35)" />
      <path d="M32 10l18 8v13c0 12-8 20-18 23-10-3-18-11-18-23V18l18-8z" fill="none" stroke="#38bdf8" strokeWidth="3.6" />
      <path d="M24 32l6 6 11-12" fill="none" stroke="#4ade80" strokeWidth="3.8" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function Shell() {
  const { api, snap, banner, setBanner, tab, setTab, changeThreatModel, refresh } = useLab();
  const isR1 = snap.threat_model === 'honest_but_curious_provider';

  const doReset = () => {
    try {
      api.reset();
      refresh();
      setBanner({ kind: 'info', text: 'Trust Lab reset to a clean world (fresh broker nonce ledger, no active sessions, clean baseline posture).' });
    } catch (e) {
      setBanner({ kind: 'error', text: (e as Error).message });
    }
  };

  return (
    <>
      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand">
            <LogoSvg />
            <div>
              <div className="brand-title">
                private_compute
                <span className="tag tone-neutral">Thread A</span>
              </div>
              <div className="brand-sub">Context-Aware Continuous Attestation · Trust Broker & Offline Verifier</div>
            </div>
          </div>

          <div className="top-controls">
            <div className="clock-pill" title="Simulator virtual clock (advances when you click clock/tick buttons)">
              <span className="clock-dot" />
              <span>{formatUtc(snap.now_ms)}</span>
            </div>
            <div className="threat-switch" title="Switch threat-model regime — affects future key releases and re-attestation ticks">
              <button type="button" className={`threat-opt${isR1 ? ' active-r1' : ''}`} onClick={() => changeThreatModel('honest_but_curious_provider')}>
                R1 · Honest-but-curious CSP
              </button>
              <button type="button" className={`threat-opt${!isR1 ? ' active-r2' : ''}`} onClick={() => changeThreatModel('fully_malicious_provider')}>
                R2 · Malicious CSP
              </button>
            </div>
            <button type="button" className="btn btn-sm btn-ghost" onClick={doReset} title="Reset simulator world to clean baseline">
              Reset lab
            </button>
          </div>
        </div>

        <nav className="nav-tabs" aria-label="Primary sections">
          {TABS.map((t) => (
            <button key={t.key} type="button" className={`nav-tab${tab === t.key ? ' active' : ''}`} onClick={() => { setBanner(null); setTab(t.key); }}>
              {t.label}
            </button>
          ))}
        </nav>
      </header>

      <main className="page">
        <div className="disclaimer-strip">
          <span>
            <strong>Simulator trust anchor, real cryptography.</strong> {snap.sim_disclaimer} All verification, policy and enclave logic is the same Rust code tested natively, compiled to WebAssembly and executed locally in your browser.
          </span>
        </div>

        {banner && (
          <div className={`banner banner-${banner.kind}`} role="status">
            <span>{banner.text}</span>
            <button type="button" onClick={() => setBanner(null)} aria-label="Dismiss">×</button>
          </div>
        )}

        {tab === 'lab' && <ThreatLab />}
        {tab === 'compute' && <SealedCompute />}
        {tab === 'verifier' && <OfflineVerifier />}
        {tab === 'graph' && <GraphAndThreatModel />}
        {tab === 'bench' && <Benchmarks />}
        {tab === 'faq' && <Faq />}
      </main>

      <footer className="footer">
        <span>
          private_compute · Thread A (context-aware continuous attestation) · IETF RATS RFC 9334 / EAT RFC 9711 vocabulary · COSE_Sign1 RFC 9052
        </span>
        <span>
          Stack: Rust (p384, minicbor, x509-cert/parser, aes-gcm, hkdf) → WebAssembly · React + TypeScript ·{' '}
          <a href="https://github.com/Jai-loading/private_compute" target="_blank" rel="noreferrer">github.com/Jai-loading/private_compute</a>
        </span>
      </footer>
    </>
  );
}

export default function App() {
  const [state, setState] = useState<{ api: LabApi; snap: Snapshot } | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    getLabApi()
      .then((api) => {
        if (!cancelled) setState({ api, snap: api.snapshot() });
      })
      .catch((e) => {
        if (!cancelled) setErr(e?.message ?? String(e));
      });
    return () => {
      cancelled = true;
    };
  }, []);

  if (err) {
    return (
      <div className="loading-screen">
        <LogoSvg />
        <h2 style={{ margin: 0 }}>Failed to initialize WebAssembly module</h2>
        <p className="muted" style={{ maxWidth: 560, textAlign: 'center' }}>{err}</p>
        <button type="button" className="btn btn-primary" onClick={() => window.location.reload()}>Reload page</button>
      </div>
    );
  }

  if (!state) {
    return (
      <div className="loading-screen">
        <div className="spinner" />
        <div style={{ fontWeight: 700, fontSize: 15 }}>Loading Rust verifier & trust broker into WebAssembly…</div>
        <div className="muted small">Running locally in your browser — no server-side verifier required</div>
      </div>
    );
  }

  return (
    <LabProvider api={state.api} initialSnap={state.snap}>
      <Shell />
    </LabProvider>
  );
}
