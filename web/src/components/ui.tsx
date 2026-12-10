import React, { useState } from 'react';
import type { CheckResult } from '../types';
import { decisionMeta } from '../utils/format';

/** Clean typographic decision label with a small status dot — intentionally NOT a pill tag. */
export function DecisionBadge({ decision, big = false }: { decision: string | null | undefined; big?: boolean }) {
  const m = decisionMeta(decision);
  return (
    <span className={`decision-text tone-${m.tone}${big ? ' decision-text-big' : ''}`}>
      <span className="decision-dot" />
      {m.label}
    </span>
  );
}

export function ScopeBadge({ scope }: { scope: string | null | undefined }) {
  if (!scope) return <span className="scope-text tone-muted">No key</span>;
  return <span className={`scope-text ${scope === 'FullRaw' ? 'tone-ok' : 'tone-warn'}`}>{scope}</span>;
}

/** Plain colored text label (kept for API compatibility; renders zero pill border/background). */
export function Tag({ children, tone = 'neutral', title }: { children: React.ReactNode; tone?: string; title?: string }) {
  return (
    <span className={`plain-tone tone-${tone}`} title={title}>
      {children}
    </span>
  );
}

export function Card({
  title,
  subtitle,
  right,
  children,
  className = '',
  accent,
}: {
  title?: React.ReactNode;
  subtitle?: React.ReactNode;
  right?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
  accent?: string;
}) {
  return (
    <section className={`card ${className}`} style={accent ? ({ '--card-accent': accent } as React.CSSProperties) : undefined}>
      {(title || right || subtitle) && (
        <header className="card-head">
          <div>
            {title && <h3 className="card-title">{title}</h3>}
            {subtitle && <p className="card-subtitle">{subtitle}</p>}
          </div>
          {right && <div className="card-right">{right}</div>}
        </header>
      )}
      <div className="card-body">{children}</div>
    </section>
  );
}

export function CheckRow({ check, compact = false }: { check: CheckResult; compact?: boolean }) {
  return (
    <div className={`check-row ${check.passed ? 'check-pass' : 'check-fail'}${compact ? ' check-compact' : ''}`}>
      <span className="check-icon" aria-hidden>
        {check.passed ? '✓' : '✕'}
      </span>
      <div className="check-text">
        <div className="check-title">
          <span>{check.label}</span>
          <code className="check-id">{check.id}</code>
        </div>
        {!compact && <div className="check-detail">{check.detail}</div>}
      </div>
    </div>
  );
}

export function ScoreGauge({ score, size = 132 }: { score: number | null | undefined; size?: number }) {
  const stroke = 11;
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  const val = score == null ? 0 : Math.max(0, Math.min(100, score));
  const offset = c * (1 - val / 100);
  const color = score == null ? '#94a3b8' : score >= 85 ? '#16a34a' : score >= 55 ? '#d97706' : '#dc2626';
  const textColor = score == null ? '#64748b' : score >= 85 ? '#15803d' : score >= 55 ? '#b45309' : '#dc2626';
  return (
    <div className="gauge-wrap" style={{ width: size, height: size }}>
      <svg width={size} height={size}>
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="rgba(100,116,139,0.16)" strokeWidth={stroke} />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke={color}
          strokeWidth={stroke}
          strokeDasharray={c}
          strokeDashoffset={offset}
          strokeLinecap="round"
          transform={`rotate(-90 ${size / 2} ${size / 2})`}
          style={{ transition: 'stroke-dashoffset 0.35s ease, stroke 0.25s ease' }}
        />
      </svg>
      <div className="gauge-center">
        <span className="gauge-value" style={{ color: textColor }}>
          {score == null ? 'n/a' : Math.round(score)}
        </span>
        <span className="gauge-label">{score == null ? 'quote gate' : '/ 100'}</span>
      </div>
    </div>
  );
}

export function HexBlock({ label, hex, previewLen = 160 }: { label: string; hex: string; previewLen?: number }) {
  const [copied, setCopied] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const shown = expanded || hex.length <= previewLen ? hex : `${hex.slice(0, previewLen)}…`;
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(hex);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      setExpanded(true);
    }
  };
  return (
    <div className="hex-block">
      <div className="hex-head">
        <span>{label}</span>
        <span className="hex-meta">
          {(hex.length / 2).toLocaleString()} bytes
          <button type="button" className="link-btn" onClick={() => setExpanded((v) => !v)}>
            {expanded ? 'collapse' : 'full'}
          </button>
          <button type="button" className="link-btn" onClick={copy}>
            {copied ? 'copied!' : 'copy'}
          </button>
        </span>
      </div>
      <code className="hex-body">{shown}</code>
    </div>
  );
}
