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
    runSafely(setBanner, () => { api.setCustomPosture(patch); refresh(); });
  };

  return (
    <div>
      <div className="callout small mb-12 flex justify-between items-center wrap gap-8" style={{ borderLeft: isR1 ? '3px solid #16a34a' : '3px solid #d97706' }}>
        <span>
          <strong>{isR1 ? 'R1 · Honest-but-curious CSP' : 'R2 · Malicious CSP'}</strong> —{' '}
          {isR1 ? 'signed posture is cross-bound and weighted into key decisions.' : 'posture is ignored for decisions; gating on quote only.'}
        </span>
        <button type="button" className="btn btn-sm" onClick={() => changeThreatModel(isR1 ? 'fully_malicious_provider' : 'honest_but_curious_provider')}>
          Switch to {isR1 ? 'R2' : 'R1'} →
        </button>
      </div>

      <Card
        title="Environment security graph"
        subtitle={snap.graph.summary}
        right={
          <div className="btn-row">
            <div className="seg" title="Network exposure">
              {(['private', 'internal', 'public'] as NetworkExposure[]).map((ne) => (
                <button key={ne} type="button" className={claims.network_exposure === ne ? 'active' : ''} onClick={() => setPosture({ network_exposure: ne })}>{ne}</button>
              ))}
            </div>
            <div className="seg" title="Host IAM privilege">
              {([['least_priv', 'least priv'], ['broad', 'broad'], ['admin', 'admin']] as [IamPrivilege, string][]).map(([v, lbl]) => (
                <button key={v} type="button" className={claims.iam_privilege === v ? 'active' : ''} onClick={() => setPosture({ iam_privilege: v })}>{lbl}</button>
              ))}
            </div>
            <button
              type="button"
              className={`btn btn-sm ${claims.vulnerabilities.some((v) => v.kev) ? 'btn-danger' : ''}`}
              onClick={() => setPosture({ critical_kev_count: claims.vulnerabilities.some((v) => v.kev && v.cvss >= 9) ? 0 : 1 })}
            >
              {claims.vulnerabilities.some((v) => v.kev) ? 'Clear KEV' : '+ Critical KEV'}
            </button>
          </div>
        }
      >
        <SecurityGraphSvg graph={snap.graph} />

        <div className="section-kicker mt-12">Correlated attack paths</div>
        {snap.graph.attack_paths.filter((p) => p.active).length === 0 ? (
          <div className="callout callout-ok small">No active toxic-combination or high-exposure path with current settings.</div>
        ) : (
          <div className="grid-2">
            {snap.graph.attack_paths.filter((p) => p.active).map((p) => (
              <div key={p.id} className={`callout ${p.severity === 'critical' ? 'callout-danger' : 'callout-warn'} small`}>
                <div className="flex justify-between items-center wrap gap-8 mb-8">
                  <strong>{p.name}</strong>
                  <Tag tone={p.severity === 'critical' ? 'revoke' : 'warn'}>{p.severity === 'critical' ? 'Critical severity' : 'High severity'}</Tag>
                </div>
                <div className="flex wrap gap-8 mb-8">
                  {p.hops.map((h, i) => <React.Fragment key={`${h}-${i}`}>{i > 0 && <span className="muted">→</span>}<code className="tiny">{h}</code></React.Fragment>)}
                </div>
                <div className="tiny">{p.description}</div>
              </div>
            ))}
          </div>
        )}
        <p className="tiny muted mt-12">Threat-model scope, PCR roles and the cross-binding rationale are in <button type="button" className="link-btn" onClick={() => { window.history.pushState({}, '', '/viva'); window.dispatchEvent(new PopStateEvent('popstate')); }}>/viva</button>.</p>
      </Card>
    </div>
  );
}
