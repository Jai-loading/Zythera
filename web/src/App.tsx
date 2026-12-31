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
import { VivaView } from './views/VivaView';

const TABS: { key: TabKey; label: string; path: string }[] = [
  { key: 'lab', label: 'Lab', path: '/' },
  { key: 'compute', label: 'Compute', path: '/compute' },
  { key: 'verifier', label: 'Verify', path: '/verify' },
  { key: 'graph', label: 'Graph', path: '/graph' },
  { key: 'bench', label: 'Results', path: '/results' },
];

function tabFromPath(path: string): TabKey {
  const found = TABS.find((t) => t.path === path.replace(/\/+$/, '') || (t.path === '/' && path === '/'));
  return found ? found.key : 'lab';
}

function LogoSvg() {
  return (
    <svg className="brand-logo" viewBox="0 0 64 64" aria-hidden>
      <defs>
        <linearGradient id="glassLogoBg" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stopColor="#e0f2fe" />
          <stop offset="100%" stopColor="#dbeafe" />
        </linearGradient>
      </defs>
      <rect width="64" height="64" rx="15" fill="url(#glassLogoBg)" stroke="rgba(2,132,199,0.3)" strokeWidth="1.5" />
      <path d="M32 11l17 7.5v12c0 11-7.5 18.5-17 22-9.5-3.5-17-11-17-22v-12L32 11z" fill="rgba(255,255,255,0.65)" stroke="#0284c7" strokeWidth="3.4" />
      <path d="M24.5 32l5.5 5.5L40 27.5" fill="none" stroke="#16a34a" strokeWidth="3.8" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function Shell() {
  const { api, snap, banner, setBanner, tab, setTab, changeThreatModel, refresh } = useLab();
  const isR1 = snap.threat_model === 'honest_but_curious_provider';
  const [route, setRoute] = useState<string>(() => window.location.pathname);

  const navigate = (path: string) => {
    if (window.location.pathname !== path) window.history.pushState({}, '', path);
    setRoute(path);
    window.scrollTo({ top: 0, left: 0 });
  };

  useEffect(() => {
    const onPop = () => setRoute(window.location.pathname);
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  useEffect(() => {
    setTab(tabFromPath(route));
  }, [route, setTab]);

  const doReset = () => {
    try {
      api.reset();
      refresh();
      setBanner({ kind: 'info', text: 'Clean world restored (fresh nonce ledger, no active sessions, clean baseline posture).' });
    } catch (e) {
      setBanner({ kind: 'error', text: (e as Error).message });
    }
  };

  if (route === '/viva' || route.startsWith('/viva/')) {
    return <VivaView onBack={() => navigate('/')} />;
  }

  return (
    <>
      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand" onClick={() => navigate('/')} style={{ cursor: 'pointer' }}>
            <LogoSvg />
            <div>
              <div className="brand-title">private_compute</div>
              <div className="brand-sub">Thread A · Context-aware key release</div>
            </div>
          </div>

          <div className="top-controls">
            <div className="clock-pill" title="Simulator virtual clock (advances when you click clock/tick buttons)">
              <span className="clock-dot" />
              <span>{formatUtc(snap.now_ms)}</span>
            </div>
            <div className="threat-switch" title="Switch threat-model regime — affects future key releases and re-attestation ticks">
              <button type="button" className={`threat-opt${isR1 ? ' active-r1' : ''}`} onClick={() => changeThreatModel('honest_but_curious_provider')}>
                R1 · Honest CSP
              </button>
              <button type="button" className={`threat-opt${!isR1 ? ' active-r2' : ''}`} onClick={() => changeThreatModel('fully_malicious_provider')}>
                R2 · Malicious CSP
              </button>
            </div>
            <button type="button" className="btn btn-sm btn-ghost" onClick={doReset} title="Reset simulator world to clean baseline">
              Reset
            </button>
          </div>
        </div>

        <nav className="nav-tabs" aria-label="Primary sections">
          {TABS.map((t) => (
            <button key={t.key} type="button" className={`nav-tab${tab === t.key ? ' active' : ''}`} onClick={() => { setBanner(null); navigate(t.path); }}>
              {t.label}
            </button>
          ))}
        </nav>
      </header>

      <main className="page">
        <div className="disclaimer-strip">
          <span>
            <strong>Simulated roots, real crypto.</strong> Pinned local PKI · COSE ES384 · X.509 · ECDH/AES-GCM · runs entirely in your browser.{' '}
            <button type="button" className="link-btn" onClick={() => navigate('/viva')}>What is simulated?</button>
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
      </main>

      <footer className="footer">
        <span>private_compute · Thread A · RATS RFC 9334 / COSE_Sign1 RFC 9052</span>
        <span className="flex items-center gap-8 wrap">
          <button type="button" className="link-btn" onClick={() => navigate('/viva')}>Presentation notes & docs (/viva)</button>
          <a href="https://github.com/Jai-loading/private_compute" target="_blank" rel="noreferrer">GitHub</a>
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
