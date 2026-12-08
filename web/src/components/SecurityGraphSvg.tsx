import React from 'react';
import type { GraphNode, GraphEdge, SecurityGraph } from '../types';

const COLORS: Record<string, string> = {
  danger: '#ef4444',
  warn: '#f59e0b',
  ok: '#22c55e',
  blocked: '#e11d48',
  muted: '#64748b',
  isolation: '#38bdf8',
  neutral: '#64748b',
};

function colorOf(status: string): string {
  return COLORS[status] ?? '#64748b';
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
  // Place labels directly along their own edge midpoint (or at 28% on the long host->enclave
  // diagonal so label pill stays clear of Dataset Vault box).
  const t = e.id === 'e6' ? 0.26 : 0.5;
  const lx = p1.x + (p2.x - p1.x) * t;
  const ly = p1.y + (p2.y - p1.y) * t;
  return { p1, p2, lx, ly };
}

export function SecurityGraphSvg({ graph }: { graph: SecurityGraph }) {
  return (
    <div style={{ width: '100%', overflowX: 'auto' }}>
      <svg viewBox="0 0 820 540" style={{ width: '100%', minWidth: 680, display: 'block' }} role="img" aria-label="Security graph of environment around enclave">
        <defs>
          {Object.entries(COLORS).map(([k, c]) => (
            <marker key={k} id={`arrow-${k}`} viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
              <path d="M 0 1 L 9 5 L 0 9 z" fill={c} />
            </marker>
          ))}
        </defs>

        <rect x="0" y="0" width="820" height="540" rx="12" fill="#090e1b" />

        <text x="20" y="24" fill="#64748b" fontSize="11" fontWeight="700" letterSpacing="0.06em">
          UNTRUSTED CLOUD ENVIRONMENT (security graph — external to TEE)
        </text>

        {/* TEE boundary */}
        <rect x="590" y="404" width="200" height="100" rx="12" fill="rgba(56,189,248,0.05)" stroke="#38bdf8" strokeWidth="1.3" strokeDasharray="6 4" />
        <text x="598" y="398" fill="#38bdf8" fontSize="10" fontWeight="700" letterSpacing="0.06em">
          TEE BOUNDARY
        </text>

        {/* Edges */}
        {graph.edges.map((e) => {
          const g = edgeGeometry(e, graph.nodes);
          if (!g) return null;
          const col = colorOf(e.status);
          const dashed = e.status === 'isolation' || e.status === 'muted';
          const pw = Math.max(48, e.label.length * 6.1 + 12);
          return (
            <g key={e.id}>
              <line
                x1={g.p1.x}
                y1={g.p1.y}
                x2={g.p2.x}
                y2={g.p2.y}
                stroke={col}
                strokeWidth={e.status === 'danger' ? 2.4 : 1.6}
                strokeOpacity={e.status === 'muted' ? 0.55 : 0.88}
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
                fill="#0c1425"
                fillOpacity="0.95"
                stroke="rgba(148,163,184,0.14)"
              />
              <text x={g.lx} y={g.ly + 3.5} textAnchor="middle" fontSize="10" fill={e.status === 'muted' ? '#94a3b8' : col} fontWeight="600">
                {e.label}
              </text>
            </g>
          );
        })}

        {/* Nodes */}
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
                rx="10"
                fill="#131c30"
                stroke={n.status === 'muted' ? '#334155' : c}
                strokeWidth={n.status === 'danger' || n.kind === 'enclave' ? 1.8 : 1.2}
              />
              <circle cx={n.x - W / 2 + 12} cy={n.y - H / 2 + 12} r="3.2" fill={c} />
              <text x={n.x} y={n.y - 5} textAnchor="middle" fontSize="11.5" fontWeight="700" fill="#e8eef8">
                {n.label.length > 26 ? `${n.label.slice(0, 25)}…` : n.label}
              </text>
              <text x={n.x} y={n.y + 13} textAnchor="middle" fontSize="9.3" fill="#94a3b8">
                {sub}
              </text>
              <title>{`${n.label}\n${n.subtitle}\nStatus: ${n.status}`}</title>
            </g>
          );
        })}

        <g transform="translate(20, 522)">
          <circle cx="5" cy="-3" r="4" fill="#ef4444" />
          <text x="14" y="1" fill="#94a3b8" fontSize="11">active risk / toxic path</text>
          <circle cx="140" cy="-3" r="4" fill="#f59e0b" />
          <text x="149" y="1" fill="#94a3b8" fontSize="11">elevated / scoped</text>
          <circle cx="272" cy="-3" r="4" fill="#22c55e" />
          <text x="281" y="1" fill="#94a3b8" fontSize="11">clean / allowed</text>
          <circle cx="378" cy="-3" r="4" fill="#e11d48" />
          <text x="387" y="1" fill="#94a3b8" fontSize="11">refused / revoked</text>
          <line x1="492" y1="-3" x2="514" y2="-3" stroke="#38bdf8" strokeWidth="1.6" strokeDasharray="4 3" />
          <text x="521" y="1" fill="#94a3b8" fontSize="11">hardware memory isolation</text>
        </g>
      </svg>
    </div>
  );
}
