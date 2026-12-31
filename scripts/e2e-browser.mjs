/**
 * End-to-end browser verification of the built Trust Lab showcase.
 *
 * Usage:
 *   1. Build the static site:  cd web && npm ci && npm run build
 *   2. Serve preview:          cd web && npx vite preview --port 4173 --strictPort
 *   3. Run this script:        node scripts/e2e-browser.mjs
 *
 * Requires `playwright-core` (drives an installed Chrome or Edge — does NOT download browsers).
 * If playwright-core is not in local node_modules, set PLAYWRIGHT_CORE_PATH to its index.js.
 * Optional env vars:
 *   BASE_URL               default http://127.0.0.1:4173
 *   BROWSER_EXECUTABLE     path to chrome.exe / msedge.exe (auto-detected on Windows by default)
 *   SCREENSHOT_DIR         default docs/images (set to "" to skip saving screenshots)
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const BASE_URL = process.env.BASE_URL || 'http://127.0.0.1:4173';
const SCREENSHOT_DIR = process.env.SCREENSHOT_DIR === '' ? '' : path.resolve(ROOT, process.env.SCREENSHOT_DIR || 'docs/images');

let pwMod;
try {
  pwMod = await import('playwright-core');
} catch {
  const alt = process.env.PLAYWRIGHT_CORE_PATH;
  if (!alt) {
    throw new Error("playwright-core not found. Run `npm install --no-save playwright-core` or set PLAYWRIGHT_CORE_PATH to its index.js.");
  }
  const target = path.isAbsolute(alt) || /^[A-Za-z]:/.test(alt) ? pathToFileURL(alt).href : alt;
  pwMod = await import(target);
}
const chromium = pwMod.chromium ?? pwMod.default?.chromium;

function findBrowser() {
  if (process.env.BROWSER_EXECUTABLE) return process.env.BROWSER_EXECUTABLE;
  const candidates = [
    'C:/Program Files/Google/Chrome/Application/chrome.exe',
    'C:/Program Files (x86)/Google/Chrome/Application/chrome.exe',
    'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
    'C:/Program Files/Microsoft/Edge/Application/msedge.exe',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error('No Chrome/Edge executable found — set BROWSER_EXECUTABLE.');
}

for (let i = 0; i < 40; i++) {
  try {
    const r = await fetch(BASE_URL);
    if (r.ok) break;
  } catch {}
  if (i === 39) throw new Error(`Preview server not reachable at ${BASE_URL}`);
  await new Promise((r) => setTimeout(r, 250));
}

if (SCREENSHOT_DIR) fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });

const browser = await chromium.launch({ executablePath: findBrowser(), headless: true, args: ['--disable-gpu'] });
const page = await browser.newPage({ viewport: { width: 1440, height: 1080 }, deviceScaleFactor: 1 });
const pageErrors = [];
const consoleErrors = [];
page.on('pageerror', (e) => pageErrors.push(e.message));
page.on('console', (m) => { if (m.type() === 'error') consoleErrors.push(m.text()); });

const shot = async (name) => {
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.waitForTimeout(120);
  if (SCREENSHOT_DIR) await page.screenshot({ path: path.join(SCREENSHOT_DIR, name) });
};

try {
  await page.goto(BASE_URL, { waitUntil: 'networkidle' });
  await page.getByRole('button', { name: 'Clean', exact: true }).waitFor({ state: 'visible', timeout: 20000 });
  console.log('PASS: WASM module loaded and Live Threat Lab rendered');

  await page.getByRole('button', { name: 'Clean', exact: true }).click();
  await page.locator('.scope-text', { hasText: /^FullRaw$/ }).first().waitFor({ state: 'visible' });
  await shot('trust-lab-clean.png');

  await page.getByRole('button', { name: 'Toxic combo', exact: true }).click();
  await page.locator('.decision-text-big', { hasText: /^DEFER$/ }).waitFor({ state: 'visible' });

  await page.getByRole('button', { name: 'Wrong PCR0', exact: true }).click();
  await page.locator('.decision-text-big', { hasText: /^REFUSE$/ }).waitFor({ state: 'visible' });

  await page.getByRole('button', { name: /Replay last/ }).click();
  await page.locator('.decision-text-big', { hasText: /^REFUSE$/ }).waitFor({ state: 'visible' });

  await page.getByRole('button', { name: 'Host splice (A10)', exact: true }).click();
  await page.locator('.decision-text-big', { hasText: /^REFUSE$/ }).waitFor({ state: 'visible' });
  await page.getByText('environment_binding_mismatch').first().waitFor({ state: 'visible' });

  await page.getByRole('button', { name: /R2 · Malicious CSP/ }).click();
  await page.getByRole('button', { name: 'Toxic combo', exact: true }).click();
  await page.locator('.decision-text-big', { hasText: /^RELEASE$/ }).first().waitFor({ state: 'visible' });
  await page.getByText('mode: quote-only-fallback').first().waitFor({ state: 'visible' });
  await page.getByRole('button', { name: /R1 · Honest CSP/ }).click();
  console.log('PASS: Presets (clean/toxic/PCR0/replay/splicing) and R2 quote-only fallback verified in browser');

  await page.getByRole('button', { name: 'Public IP', exact: true }).click();
  await page.locator('.decision-text-big', { hasText: /^RELEASE-SCOPED$/ }).waitFor({ state: 'visible' });
  await page.getByRole('button', { name: /Open in Compute/ }).click();
  await page.getByRole('button', { name: /Decrypt & Export Raw Rows/ }).click();
  await page.getByText('Computation blocked inside enclave').first().waitFor({ state: 'visible' });
  await page.getByRole('button', { name: /Compute Aggregate Stats/ }).click();
  await page.getByText('Offline verification passed').first().waitFor({ state: 'visible' });
  await page.getByText('Raw records redacted:').first().waitFor({ state: 'visible' });
  await shot('sealed-compute-scoped.png');
  console.log('PASS: Sealed Compute enforces AggregateOnly ScopeViolation on raw rows and signs valid aggregate bundles');

  await page.getByRole('button', { name: /Load in Offline Verifier/ }).click();
  await page.getByText('BUNDLE VALID OFFLINE').first().waitFor({ state: 'visible' });

  await page.getByRole('button', { name: /Tampered scope label \(INVALID\)/ }).first().click();
  await page.getByText('BUNDLE REJECTED').first().waitFor({ state: 'visible' });
  await shot('offline-verifier.png');

  await page.getByRole('button', { name: /Clean release — FullRaw rows \(VALID\)/ }).first().click();
  await page.getByText('BUNDLE VALID OFFLINE').first().waitFor({ state: 'visible' });
  await page.getByRole('button', { name: 'Inflate salary' }).click();
  await page.getByText('BUNDLE REJECTED').first().waitFor({ state: 'visible' });
  console.log('PASS: Offline Verifier samples, cross-tab handoff and live JS tampering verified');

  await page.getByRole('button', { name: 'Graph', exact: true }).click();
  const kevBtn = page.getByRole('button', { name: /Critical KEV|Clear KEV/ });
  if ((await kevBtn.innerText()).startsWith('+')) await kevBtn.click();
  await page.locator('.seg button', { hasText: /^public$/ }).first().click();
  await page.locator('.seg button', { hasText: /^admin$/ }).first().click();
  await page.getByText('Toxic combination: full 3-leg attack path').first().waitFor({ state: 'visible' });
  if (SCREENSHOT_DIR) {
    await page.locator('svg[aria-label="Security graph of environment around enclave"]').screenshot({ path: path.join(SCREENSHOT_DIR, 'security-graph.png') });
  }
  console.log('PASS: Live security graph highlights toxic combination attack path');

  await page.getByRole('button', { name: 'Results', exact: true }).click();
  await page.getByRole('button', { name: /Run live WASM benchmark/ }).click();
  await page.getByText('Batched Date.now() timing').first().waitFor({ state: 'visible', timeout: 60000 });
  console.log('PASS: Live WASM benchmark executed inside browser');

  await page.getByRole('button', { name: /Presentation notes & docs/ }).click();
  await page.waitForFunction(() => window.location.pathname === '/viva');
  await page.getByText('Elevator pitch').first().waitFor({ state: 'visible' });
  console.log('PASS: /viva hidden subroute renders presentation notes');
  await page.getByRole('button', { name: /Back to lab/ }).click();
  await page.waitForFunction(() => window.location.pathname === '/');

  if (pageErrors.length > 0) throw new Error(`Uncaught page errors: ${pageErrors.join(' | ')}`);
  console.log('ALL BROWSER E2E CHECKS PASSED (pageErrors=0, consoleErrors=' + consoleErrors.length + ')');
  if (consoleErrors.length > 0) console.log('Console error messages (non-fatal):', JSON.stringify(consoleErrors));
} finally {
  await browser.close();
}
