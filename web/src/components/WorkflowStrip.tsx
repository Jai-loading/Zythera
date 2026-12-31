import React, { useState } from 'react';

const STEPS = [
  {
    n: 1,
    title: 'Attest',
    sub: 'Enclave quote · PCR0/1/2 + ephemeral key',
    detail: 'The enclave generates a P-384 key inside its boundary and asks the simulator NSM for a signed quote binding that public_key and its PCR measurements.',
  },
  {
    n: 2,
    title: 'Posture',
    sub: 'Host risk · exposure · CVEs · IAM',
    detail: 'A separately rooted posture emitter signs current host security claims: network exposure, open ports, vulnerabilities, IAM privilege and scan freshness.',
  },
  {
    n: 3,
    title: 'Bind',
    sub: 'Pinned roots · module_id + PCR3',
    detail: 'Both documents are verified against pinned root fingerprints and cross-bound by module_id and host IAM PCR3 — a clean posture from another host is refused.',
  },
  {
    n: 4,
    title: 'Decide',
    sub: 'Policy-v1 → 5-way key decision',
    detail: 'release · release-scoped · defer · refuse · revoke. Toxic combination and stale TCB bypass grace; soft risk drops use hysteresis.',
  },
  {
    n: 5,
    title: 'Unseal',
    sub: 'ECDH envelope → scoped compute → signed result',
    detail: 'Only on release does the broker wrap the dataset DEK to the quote public_key. The enclave enforces the authenticated inner scope and signs a verifiable result bundle.',
  },
];

export function WorkflowStrip({ activeStep = 4, decision }: { activeStep?: number | null; decision?: string | null }) {
  const [openStep, setOpenStep] = useState<number | null>(null);
  const decisionTone = decision === 'release' ? 'ok' : decision === 'release-scoped' ? 'warn' : decision === 'revoke' || decision === 'refuse' ? 'danger' : decision === 'defer' ? 'defer' : 'neutral';

  return (
    <div className="workflow-card">
      <div className="workflow-head">
        <span className="section-kicker" style={{ margin: 0 }}>How a key is released</span>
        <span className="muted tiny">Click a step to see what happens</span>
      </div>
      <div className="workflow-strip">
        {STEPS.map((s, idx) => {
          const active = activeStep === s.n;
          const tone = s.n === 4 && active ? decisionTone : 'neutral';
          return (
            <React.Fragment key={s.n}>
              <button
                type="button"
                className={`workflow-step${active ? ' active' : ''} tone-${tone}`}
                onClick={() => setOpenStep(openStep === s.n ? null : s.n)}
              >
                <span className="workflow-num">{s.n}</span>
                <span className="workflow-text">
                  <strong>{s.title}</strong>
                  <span>{s.sub}</span>
                </span>
              </button>
              {idx < STEPS.length - 1 && <span className="workflow-arrow" aria-hidden>→</span>}
            </React.Fragment>
          );
        })}
      </div>
      {openStep != null && (
        <div className="workflow-detail">
          <strong>Step {openStep} · {STEPS[openStep - 1].title}</strong> — {STEPS[openStep - 1].detail}
        </div>
      )}
    </div>
  );
}
