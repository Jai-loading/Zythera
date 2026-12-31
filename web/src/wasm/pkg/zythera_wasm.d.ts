/* tslint:disable */
/* eslint-disable */

export class WasmTrustLab {
    free(): void;
    [Symbol.dispose](): void;
    apply_preset(preset: string): string;
    compute(op: string, session_id?: string | null): string;
    get_bundle_by_log(log_id: string): string | undefined;
    constructor();
    reattest(session_id?: string | null): string;
    replay_last(): string;
    request_key(mutation?: string | null): string;
    reset(): string;
    run_wasm_benchmarks(): string;
    sample_bundles(): string;
    set_custom_posture(json: string): string;
    set_focus_session(session_id: string): string;
    set_threat_model(mode: string): string;
    snapshot(): string;
    tick_all_sessions(advance_ms: number, run_reattest: boolean): string;
    verify_bundle(bundle_json: string, policy_override_json: string | null | undefined, at_current_clock: boolean): string;
}

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_wasmtrustlab_free: (a: number, b: number) => void;
    readonly wasmtrustlab_apply_preset: (a: number, b: number, c: number) => [number, number];
    readonly wasmtrustlab_compute: (a: number, b: number, c: number, d: number, e: number) => [number, number];
    readonly wasmtrustlab_get_bundle_by_log: (a: number, b: number, c: number) => [number, number];
    readonly wasmtrustlab_new: () => number;
    readonly wasmtrustlab_reattest: (a: number, b: number, c: number) => [number, number];
    readonly wasmtrustlab_replay_last: (a: number) => [number, number];
    readonly wasmtrustlab_request_key: (a: number, b: number, c: number) => [number, number];
    readonly wasmtrustlab_reset: (a: number) => [number, number];
    readonly wasmtrustlab_run_wasm_benchmarks: (a: number) => [number, number];
    readonly wasmtrustlab_sample_bundles: (a: number) => [number, number];
    readonly wasmtrustlab_set_custom_posture: (a: number, b: number, c: number) => [number, number];
    readonly wasmtrustlab_set_focus_session: (a: number, b: number, c: number) => [number, number];
    readonly wasmtrustlab_set_threat_model: (a: number, b: number, c: number) => [number, number];
    readonly wasmtrustlab_snapshot: (a: number) => [number, number];
    readonly wasmtrustlab_tick_all_sessions: (a: number, b: number, c: number) => [number, number];
    readonly wasmtrustlab_verify_bundle: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number];
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
