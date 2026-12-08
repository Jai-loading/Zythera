import React, { createContext, useCallback, useContext, useMemo, useState } from 'react';
import type { LabApi } from './wasm/bridge';
import type {
  ActionResult,
  BrokerResponse,
  KeyIngestOutcome,
  Snapshot,
  ThreatModelMode,
} from './types';

export type TabKey = 'lab' | 'compute' | 'verifier' | 'graph' | 'bench' | 'faq';

export interface BannerMsg {
  kind: 'info' | 'warn' | 'error' | 'ok';
  text: string;
}

interface LabContextValue {
  api: LabApi;
  snap: Snapshot;
  lastResponse: BrokerResponse | null;
  lastIngest: { outcome: KeyIngestOutcome | null; error: string | null } | null;
  banner: BannerMsg | null;
  setBanner: (b: BannerMsg | null) => void;
  tab: TabKey;
  setTab: (t: TabKey) => void;
  handoff: { json: string; label: string; nonce: number } | null;
  openInVerifier: (bundleOrJson: unknown, label?: string) => void;
  refresh: () => void;
  applyActionResult: (r: ActionResult, bannerText?: string, bannerKind?: BannerMsg['kind']) => void;
  syncTickResult: (snapshot: Snapshot, responses: BrokerResponse[], focusBanner?: string) => void;
  changeThreatModel: (mode: ThreatModelMode) => void;
  setFocusSession: (sid: string) => void;
}

const LabCtx = createContext<LabContextValue | null>(null);

export function LabProvider({ api, initialSnap, children }: { api: LabApi; initialSnap: Snapshot; children: React.ReactNode }) {
  const [snap, setSnap] = useState<Snapshot>(initialSnap);
  const [lastResponse, setLastResponse] = useState<BrokerResponse | null>(null);
  const [lastIngest, setLastIngest] = useState<{ outcome: KeyIngestOutcome | null; error: string | null } | null>(null);
  const [banner, setBanner] = useState<BannerMsg | null>(null);
  const [tab, setTab] = useState<TabKey>('lab');
  const [handoff, setHandoff] = useState<{ json: string; label: string; nonce: number } | null>(null);

  const refresh = useCallback(() => {
    setSnap(api.snapshot());
  }, [api]);

  const applyActionResult = useCallback(
    (r: ActionResult, bannerText?: string, bannerKind: BannerMsg['kind'] = 'info') => {
      setSnap(r.snapshot);
      if (r.response) setLastResponse(r.response);
      setLastIngest({ outcome: r.ingest_outcome, error: r.ingest_error });
      if (r.error) setBanner({ kind: 'warn', text: r.error });
      else if (bannerText || r.note) setBanner({ kind: bannerKind, text: bannerText ?? r.note ?? '' });
    },
    []
  );

  const syncTickResult = useCallback((snapshot: Snapshot, responses: BrokerResponse[], focusBanner?: string) => {
    setSnap(snapshot);
    if (responses.length > 0) {
      setLastResponse(responses[responses.length - 1]);
      setLastIngest(null);
    }
    if (focusBanner) setBanner({ kind: 'info', text: focusBanner });
  }, []);

  const openInVerifier = useCallback((bundleOrJson: unknown, label = 'Imported bundle') => {
    const json = typeof bundleOrJson === 'string' ? (bundleOrJson as string) : JSON.stringify(bundleOrJson, null, 2);
    setHandoff({ json, label, nonce: Date.now() + Math.floor(Math.random() * 1000) });
    setTab('verifier');
  }, []);

  const changeThreatModel = useCallback(
    (mode: ThreatModelMode) => {
      try {
        const next = api.setThreatModel(mode);
        setSnap(next);
        if (mode === 'fully_malicious_provider') {
          setBanner({
            kind: 'warn',
            text: 'R2 threat model active (malicious cloud provider): broker ignores posture for decisions and uses quote-only fallback. Run a new key request or re-attestation to see it take effect.',
          });
        } else {
          setBanner({
            kind: 'info',
            text: 'R1 threat model active (honest-but-curious provider): posture evidence is verified, cross-bound and weighted into decisions.',
          });
        }
      } catch (e) {
        setBanner({ kind: 'error', text: (e as Error).message });
      }
    },
    [api]
  );

  const setFocusSession = useCallback(
    (sid: string) => {
      setSnap(api.setFocusSession(sid));
    },
    [api]
  );

  const value = useMemo<LabContextValue>(
    () => ({
      api,
      snap,
      lastResponse,
      lastIngest,
      banner,
      setBanner,
      tab,
      setTab,
      handoff,
      openInVerifier,
      refresh,
      applyActionResult,
      syncTickResult,
      changeThreatModel,
      setFocusSession,
    }),
    [api, snap, lastResponse, lastIngest, banner, tab, handoff, openInVerifier, refresh, applyActionResult, syncTickResult, changeThreatModel, setFocusSession]
  );

  return <LabCtx.Provider value={value}>{children}</LabCtx.Provider>;
}

export function useLab(): LabContextValue {
  const ctx = useContext(LabCtx);
  if (!ctx) throw new Error('useLab used outside LabProvider');
  return ctx;
}

export function runSafely<T = void>(setBanner: (b: BannerMsg | null) => void, fn: () => T): T | undefined {
  try {
    return fn();
  } catch (e) {
    setBanner({ kind: 'error', text: (e as Error).message || String(e) });
    return undefined;
  }
}
