import init, { WasmTrustLab } from './pkg/zythera_wasm.js';
import wasmUrl from './pkg/zythera_wasm_bg.wasm?url';
import type {
  ActionResult,
  AttestationBundle,
  BundleVerificationReport,
  ComputeAttemptResult,
  CustomPostureInput,
  SampleBundleItem,
  Snapshot,
  ThreatModelMode,
  TickAllResult,
  WasmBenchReport,
} from '../types';

let apiPromise: Promise<LabApi> | null = null;

export function getLabApi(): Promise<LabApi> {
  if (!apiPromise) {
    apiPromise = (async () => {
      await init({ module_or_path: wasmUrl });
      return new LabApi(new WasmTrustLab());
    })();
  }
  return apiPromise;
}

function parseJson<T>(raw: string): T {
  const parsed = JSON.parse(raw) as T & { error?: string; ok?: boolean };
  if (parsed && typeof parsed === 'object' && 'error' in parsed && parsed.error && parsed.ok === false) {
    throw new Error(String(parsed.error));
  }
  return parsed;
}

export class LabApi {
  private lab: WasmTrustLab;
  constructor(lab: WasmTrustLab) {
    this.lab = lab;
  }

  snapshot(): Snapshot {
    return parseJson<Snapshot>(this.lab.snapshot());
  }

  reset(): Snapshot {
    return parseJson<Snapshot>(this.lab.reset());
  }

  setThreatModel(mode: ThreatModelMode): Snapshot {
    const raw = this.lab.set_threat_model(mode);
    const p = JSON.parse(raw);
    if (p && p.error && typeof p.ok === 'undefined' && !p.decision_counts) {
      throw new Error(p.error);
    }
    return p as Snapshot;
  }

  applyPreset(preset: string): Snapshot {
    return parseJson<Snapshot>(this.lab.apply_preset(preset));
  }

  setCustomPosture(input: CustomPostureInput): Snapshot {
    return parseJson<Snapshot>(this.lab.set_custom_posture(JSON.stringify(input)));
  }

  requestKey(mutation?: string | null): ActionResult {
    const r = parseJson<ActionResult>(this.lab.request_key(mutation ?? null));
    if (!r.ok && r.error) throw new Error(r.error);
    return r;
  }

  replayLast(): ActionResult {
    return parseJson<ActionResult>(this.lab.replay_last());
  }

  reattest(sessionId?: string | null): ActionResult {
    return parseJson<ActionResult>(this.lab.reattest(sessionId ?? null));
  }

  tickAll(advanceMs: number, runReattest: boolean): TickAllResult {
    return parseJson<TickAllResult>(this.lab.tick_all_sessions(advanceMs, runReattest));
  }

  setFocusSession(sessionId: string): Snapshot {
    return parseJson<Snapshot>(this.lab.set_focus_session(sessionId));
  }

  compute(op: 'full' | 'agg', sessionId?: string | null): ComputeAttemptResult {
    return parseJson<ComputeAttemptResult>(this.lab.compute(op, sessionId ?? null));
  }

  getBundleByLog(logId: string): string | undefined {
    const s = this.lab.get_bundle_by_log(logId);
    return s ?? undefined;
  }

  verifyBundle(bundleJson: string, policyOverrideJson?: string | null, atCurrentClock = false): BundleVerificationReport {
    return parseJson<BundleVerificationReport>(this.lab.verify_bundle(bundleJson, policyOverrideJson ?? null, atCurrentClock));
  }

  sampleBundles(): SampleBundleItem[] {
    return parseJson<SampleBundleItem[]>(this.lab.sample_bundles());
  }

  runWasmBenchmarks(): WasmBenchReport {
    return parseJson<WasmBenchReport>(this.lab.run_wasm_benchmarks());
  }
}

export function prettyBundleJson(b: AttestationBundle | string): string {
  return typeof b === 'string' ? b : JSON.stringify(b, null, 2);
}

export function downloadJson(filename: string, content: string) {
  const blob = new Blob([content], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}
