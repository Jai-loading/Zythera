import React from 'react';
import type { TimelineEntry } from '../types';
import { decisionMeta } from '../utils/format';

const DOT_COLORS: Record<string, string> = {
  ok: '#22c55e',
  warn: '#f59e0b',
  defer: '#a78bfa',
  danger: '#ef4444',
  revoke: '#e11d48',
  neutral: '#64748b',
};

export function TimelineChart({ entries }: { entries: TimelineEntry[] }) {
  const scored = entries.filter((e) => e.score != null).slice(-40);
  if (scored.length === 0) {
    return <p className="muted small">Trigger key requests or re-attestations to plot context trust score over time.</p>;
  }

  const W = 640;
  const H = 150;
  const padL = 30;
  const padR = 56;
  const padT = 14;
  const padB = 22;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const n = scored.length;
  const xOf = (i: number) => (n === 1 ? padL + plotW / 2 : padL + (i / (n - 1)) * plotW);
  const yOf = (s: number) => padT + (1 - s / 100) * plotH;

  const y85 = yOf(85);
  const y55 = yOf(55);

  return (
    <svg viewBox={`0 0 ${W} ${H}`} style={{ width: '100%', display: 'block' }} role="img" aria-label="Trust score timeline">
      {/* Threshold bands */}
      <rect x={padL} y={yOf(100)} width={plotW} height={y85 - yOf(100)} fill="rgba(34,197,94,0.05)" />
      <rect x={padL} y={y85} width={plotW} height={y55 - y85} fill="rgba(245,158,11,0.06)" />
      <rect x={padL} y={y55} width={plotW} height={yOf(0) - y55} fill="rgba(239,68,68,0.06)" />

      <line x1={padL} y1={y85} x2={padL + plotW} y2={y85} stroke="#22c55e" strokeOpacity="0.45" strokeDasharray="4 4" />
      <line x1={padL} y1={y55} x2={padL + plotW} y2={y55} stroke="#f59e0b" strokeOpacity="0.45" strokeDasharray="4 4" />
      <text x={padL + plotW + 5} y={y85 + 3} fill="#4ade80" fontSize="9.5">85 full</text>
      <text x={padL + plotW + 5} y={y55 + 3} fill="#fbbf24" fontSize="9.5">55 scope</text>

      {[0, 50, 100].map((v) => (
        <text key={v} x={padL - 7} y={yOf(v) + 3} textAnchor="end" fill="#64748b" fontSize="9.5">
          {v}
        </text>
      ))}

      {n >= 2 && (
        <polyline
          fill="none"
          stroke="#38bdf8"
          strokeWidth="1.8"
          strokeOpacity="0.75"
          points={scored.map((s, i) => `${xOf(i)},${yOf(s.score ?? 0)}`).join(' ')}
        />
      )}

      {scored.map((s, i) => {
        const m = decisionMeta(s.decision);
        const col = DOT_COLORS[m.tone] ?? '#64748b';
        return (
          <circle key={s.seq} cx={xOf(i)} cy={yOf(s.score ?? 0)} r="4.3" fill={col} stroke="#0b1120" strokeWidth="1.5">
            <title>{`#${s.seq} ${s.label}\nscore=${s.score} | decision=${s.decision}`}</title>
          </circle>
        );
      })}

      <text x={padL} y={H - 6} fill="#64748b" fontSize="9.5">
        first event #{scored[0].seq}
      </text>
      <text x={padL + plotW} y={H - 6} textAnchor="end" fill="#64748b" fontSize="9.5">
        latest #{scored[scored.length - 1].seq}
      </text>
    </svg>
  );
}
