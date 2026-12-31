/**
 * Pure-Node smoke test of the committed WebAssembly binary (web/src/wasm/pkg).
 * Zero npm dependencies required — uses only Node built-ins.
 *
 * Run: node scripts/smoke-wasm.mjs
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG = path.resolve(__dirname, '..', 'web', 'src', 'wasm', 'pkg');
const jsPath = path.join(PKG, 'zythera_wasm.js');
const wasmPath = path.join(PKG, 'zythera_wasm_bg.wasm');

if (!fs.existsSync(jsPath) || !fs.existsSync(wasmPath)) {
  console.error('Missing compiled WASM artifacts in web/src/wasm/pkg. Run bash scripts/build-wasm.sh first.');
  process.exit(2);
}

const mod = await import(pathToFileURL(jsPath).href);
await mod.default({ module_or_path: fs.readFileSync(wasmPath) });

const lab = new mod.WasmTrustLab();
let passCount = 0;
const check = (cond, msg) => {
  assert.ok(cond, msg);
  passCount++;
  console.log(`  PASS  ${msg}`);
};

console.log('Running Node smoke test against committed WASM binary…');

const s0 = JSON.parse(lab.snapshot());
check(s0.active_sessions.length === 0, 'fresh world starts with zero active sessions');

const cases = [
  ['clean', null, 'release', true],
  ['public-ip', null, 'release-scoped', true],
  ['kev-cve', null, 'release-scoped', true],
  ['toxic-combo', null, 'defer', false],
  ['stale-tcb', null, 'defer', false],
  ['wrong-pcr0', null, 'refuse', false],
  ['stale-posture', null, 'defer', false],
  ['splice-posture', null, 'refuse', false],
  ['expired-leaf', 'expired-leaf', 'refuse', false],
  ['tamper-cose', 'tamper-cose', 'refuse', false],
  ['swap-pubkey', 'swap-pubkey', 'refuse', false],
];

for (const [preset, mutation, expectedDecision, expectKey] of cases) {
  lab.apply_preset(preset);
  const r = JSON.parse(lab.request_key(mutation));
  check(r.response.decision === expectedDecision, `${preset} -> decision ${expectedDecision} (got ${r.response.decision})`);
  check((r.response.wrapped_key !== null) === expectKey, `${preset} -> key_released === ${expectKey}`);
  if (!expectedDecision || expectedDecision === 'defer' || expectedDecision === 'refuse' || expectedDecision === 'revoke') {
    if (expectedDecision !== 'release' && expectedDecision !== 'release-scoped') {
      check(r.response.wrapped_key === null, `${preset} -> non-release carries NO key envelope`);
    }
  }
}

// Replay last exchange -> refused by stateful nonce ledger even when quote crypto passes
const replay = JSON.parse(lab.replay_last());
check(replay.response.decision === 'refuse', 'replaying last exchange refused');
check(replay.response.reason_codes.length === new Set(replay.response.reason_codes).size, 'reason_codes deduplicated');

// R2 quote-only fallback
lab.set_threat_model('fully_malicious_provider');
lab.apply_preset('toxic-combo');
const r2 = JSON.parse(lab.request_key(null));
check(r2.response.decision === 'release' && r2.response.trust_mode === 'quote-only-fallback' && r2.response.posture_used === false, 'R2 ignores toxic posture and flags quote-only-fallback');
lab.set_threat_model('honest_but_curious_provider');

// Sealed compute scope enforcement + offline verification of JS-stringified bundle
lab.apply_preset('public-ip');
const sr = JSON.parse(lab.request_key(null));
const sid = sr.response.session_id;
const rawAttempt = JSON.parse(lab.compute('full', sid));
check(!rawAttempt.ok && rawAttempt.error_kind === 'ScopeViolation', 'AggregateOnly key rejects raw row export (ScopeViolation)');
const aggAttempt = JSON.parse(lab.compute('agg', sid));
check(aggAttempt.ok && aggAttempt.bundle_valid_offline === true, 'AggregateOnly key computes aggregates and bundle passes offline verify');

const jsStringified = JSON.stringify(aggAttempt.bundle);
const vb = JSON.parse(lab.verify_bundle(jsStringified, null, false));
check(vb.valid === true, 'JS JSON.stringify roundtrip bundle still verifies VALID offline (numeric semantic equality)');

const samples = JSON.parse(lab.sample_bundles());
for (const s of samples) {
  const r = JSON.parse(lab.verify_bundle(JSON.stringify(s.bundle), null, false));
  check(r.valid === s.expected_valid, `sample '${s.label}' matches expected_valid=${s.expected_valid}`);
}

lab.free?.();
console.log(`\nALL ${passCount} NODE WASM SMOKE ASSERTIONS PASSED (against committed .wasm binary).`);
