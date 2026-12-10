import React from 'react';
import type { GraphNode, GraphEdge, SecurityGraph } from '../types';

const COLORS: Record<string, string> = {
  danger: '#ef4444',
  warn: '#d97706',
  ok: '#16a34a',
  blocked: '#e11d48',
  muted: '#94a3b8',
  isolation: '#0ea5e9',
  neutral: '#94a3b8',
};

const TEXT_COLORS: Record<string, string> = {
  danger: '#dc2626',
  warn: '#b45309',
  ok: '#15803d',
  blocked: '#be123c',
  muted: '#64748b',
  isolation: '#0369a1',
  neutral: '#475569',
};

function colorOf(status: string): string {
  return COLORS[status] ?? '#94a3b8';
}

function textColorOf(status: string): string {
  return TEXT_COLORS[status] ?? '#475569';
}

const W = 176;
const H = 62;

function boundaryPoint(from: { x: number; y: number }, toward: { x: number; y: number }) {
  const dx = toward.x - from.x;
  const dy = toward.y - from.y;
  if (dx === 0 && dy === 0) return { x: from.x, y: from.y };
  const tx = Math.abs(dx) / (W / 2);
  const ty = Math.abs(dy) / (H / 2);
  const t = 1 / Math.max(tx, ty);
  return { x: from.x + dx * t, y: from.y + dy * t };
}

function edgeGeometry(e: GraphEdge, nodes: GraphNode[]) {
  const a = nodes.find((n) => n.id === e.from);
  const b = nodes.find((n) => n.id === e.to);
  if (!a || !b) return null;
  const p1 = boundaryPoint(a, b);
  const p2 = boundaryPoint(b, a);
  const t = e.id === 'e6' ? 0.26 : 0.5;
  const lx = p1.x + (p2.x - p1.x) * t;
  const ly = p1.y + (p2.y - p1.y) * t;
  return { p1, p2, lx, ly };
}

export function SecurityGraphSvg({ graph }: { graph: SecurityGraph }) {
  return (
    <div style={{ width: '100%', overflowX: 'auto' }}>
      <svg viewBox="0 0 820 540" style={{ width: '100%', minWidth: 680, display: 'block', borderRadius: 14 }} role="img" aria-label="Security graph of environment around enclave">
        <defs>
          {Object.entries(COLORS).map(([k, c]) => (
            <marker key={k} id={`arrow-${k}`} viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
              <path d="M 0 1 L 9 5 L 0 9 z" fill={c} />
            </marker>
          ))}
        </defs>

        <rect x="0" y="0" width="820" height="540" rx="14" fill="#f4f8ff" fillOpacity="0.65" />

        <text x="20" y="24" fill="#475569" fontSize="11" fontWeight="700" letterSpacing="0.06em">
          UNTRUSTED CLOUD ENVIRONMENT (security graph — external to TEE)
        </text>

        <rect x="590" y="404" width="200" height="100" rx="12" fill="#e0f2fe" fillOpacity="0.5" stroke="#0284c7" strokeWidth="1.4" strokeDasharray="6 4" />
        <text x="598" y="398" fill="#0369a1" fontSize="10" fontWeight="700" letterSpacing="0.06em">
          TEE BOUNDARY
        </text>

        {graph.edges.map((e) => {
          const g = edgeGeometry(e, graph.nodes);
          if (!g) return null;
          const stroke = colorOf(e.status);
          const dashed = e.status === 'isolation' || e.status === 'muted';
          const pw = Math.max(48, e.label.length * 6.1 + 12);
          return (
            <g key={e.id}>
              <line
                x1={g.p1.x}
                y1={g.p1.y}
                x2={g.p2.x}
                y2={g.p2.y}
                stroke={stroke}
                strokeWidth={e.status === 'danger' ? 2.4 : 1.7}
                strokeOpacity={e.status === 'muted' ? 0.6 : 0.92}
                strokeDasharray={dashed ? '5 4' : undefined}
                markerEnd={`url(#arrow-${e.status in COLORS ? e.status : 'neutral'})`}
              >
                <title>{`${e.from} → ${e.to}: ${e.label}`}</title>
              </line>
              <rect
                x={g.lx - pw / 2}
                y={g.ly - 9}
                width={pw}
                height={18}
                rx="5"
                fill="#ffffff"
                fillOpacity="0.95"
                stroke="rgba(100,116,139,0.24)"
              />
              <text x={g.lx} y={g.ly + 3.5} textAnchor="middle" fontSize="10" fill={textColorOf(e.status)} fontWeight="700">
                {e.label}
              </text>
            </g>
          );
        })}

        {graph.nodes.map((n) => {
          const c = colorOf(n.status);
          const sub = n.subtitle.length > 33 ? `${n.subtitle.slice(0, 32)}…` : n.subtitle;
          return (
            <g key={n.id}>
              <rect
                x={n.x - W / 2}
                y={n.y - H / 2}
                width={W}
                height={H}
                rx="11"
                fill="#ffffff"
                fillOpacity="0.92"
                stroke={n.status === 'muted' ? '#cbd5e1' : c}
                strokeWidth={n.status === 'danger' || n.kind === 'enclave' ? 1.9 : 1.3}
              />
              <circle cx={n.x - W / 2 + 12} cy={n.y - H / 2 + 12} r="3.2" fill={c} />
              <text x={n.x} y={n.y - 5} textAnchor="middle" fontSize="11.5" fontWeight="700" fill="#0f172a">
                {n.label.length > 26 ? `${n.label.slice(0, 25)}…` : n.label}
              </text>
              <text x={n.x} y={n.y + 13} textAnchor="middle" fontSize="9.3" fill="#475569">
                {sub}
              </text>
              <title>{`${n.label}\n${n.subtitle}\nStatus: ${n.status}`}</title>
            </g>
          );
        })}

        <g transform="translate(20, 522)">
          <circle cx="5" cy="-3" r="4" fill="#ef4444" />
          <text x="14" y="1" fill="#475569" fontSize="11">active risk / toxic path</text>
          <circle cx="140" cy="-3" r="4" fill="#d97706" />
          <text x="149" y="1" fill="#475569" fontSize="11">elevated / scoped</text>
          <circle cx="272" cy="-3" r="4" fill="#16a34a" />
          <text x="281" y="1" fill="#475569" fontSize="11">clean / allowed</text>
          <circle cx="378" cy="-3" r="4" fill="#e11d48" />
          <text x="387" y="1" fill="#475569" fontSize="11">refused / revoked</text>
          <line x1="492" y1="-3" x2="514" y2="-3" stroke="#0ea5e9" strokeWidth="1.8" strokeDasharray="4 3" />
          <text x="521" y="1" fill="#475569" fontSize="11">hardware memory isolation</text>
        </g>
      </svg>
    </div>
  );
}
