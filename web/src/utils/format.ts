import type { Decision, Scope } from '../types';

export function shortHex(hex: string, head = 12, tail = 8): string {
  if (!hex) return '—';
  if (hex.length <= head + tail + 3) return hex;
  return `${hex.slice(0, head)}…${hex.slice(-tail)}`;
}

export function formatUtc(ms: number): string {
  const iso = new Date(ms).toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)} UTC`;
}

export function formatClockTime(ms: number): string {
  return new Date(ms).toISOString().slice(11, 19) + ' UTC';
}

export function formatDuration(ms: number): string {
  const neg = ms < 0;
  const abs = Math.abs(Math.round(ms));
  const sign = neg ? '-' : '';
  if (abs < 1000) return `${sign}${abs} ms`;
  if (abs < 60_000) return `${sign}${(abs / 1000).toFixed(1)} s`;
  const m = Math.floor(abs / 60_000);
  const s = Math.round((abs % 60_000) / 1000);
  return `${sign}${m}m ${s}s`;
}

export function formatInt(n: number): string {
  return n.toLocaleString('en-US', { maximumFractionDigits: 0 });
}

export function formatDec(n: number, digits = 2): string {
  return n.toLocaleString('en-US', { minimumFractionDigits: digits, maximumFractionDigits: digits });
}

export const DECISION_META: Record<string, { label: string; short: string; tone: string }> = {
  release: { label: 'RELEASE', short: 'release', tone: 'ok' },
  'release-scoped': { label: 'RELEASE-SCOPED', short: 'release-scoped', tone: 'warn' },
  defer: { label: 'DEFER', short: 'defer', tone: 'defer' },
  refuse: { label: 'REFUSE', short: 'refuse', tone: 'danger' },
  revoke: { label: 'REVOKE', short: 'revoke', tone: 'revoke' },
  preset: { label: 'PRESET', short: 'preset', tone: 'neutral' },
  mode: { label: 'MODE', short: 'mode', tone: 'neutral' },
  clock: { label: 'CLOCK', short: 'clock', tone: 'neutral' },
};

export function decisionMeta(d: string | null | undefined) {
  if (!d) return { label: 'NO RESULT YET', short: 'none', tone: 'neutral' };
  return DECISION_META[d] ?? { label: d.toUpperCase(), short: d, tone: 'neutral' };
}

export function scopeLabel(s: Scope | string | null | undefined): string {
  if (!s) return 'No key material';
  if (s === 'FullRaw') return 'FullRaw — raw records + aggregates';
  if (s === 'AggregateOnly') return 'AggregateOnly — aggregates only, rows redacted';
  return String(s);
}

export function bytesFromU8Array(arr: number[]): string {
  return arr.map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function isDecision(d: string): d is Decision {
  return d === 'release' || d === 'release-scoped' || d === 'defer' || d === 'refuse' || d === 'revoke';
}
