# Deployment Guide — Vercel & Netlify (Static Showcase)

> **Status honesty note:** the configuration files below are written and validated locally, and the exact
> `npm ci && npm run build` production build has been tested locally via `vite preview` plus our headless
> Chrome E2E suite (`scripts/e2e-browser.mjs`). **We have not yet deployed to Vercel or Netlify's cloud**
> from this workflow (push and deploy happen after local review). Expectations below are documented config
> behavior, not a claimed live URL.

---

## Why deployment needs only Node (no Rust on Vercel/Netlify)

- The web app is a **pure static SPA** (`web/` — Vite + React + TypeScript) loading Rust-compiled **WebAssembly** directly in the browser.
- There are **no serverless functions, databases or environment secrets** — offline bundle verification literally runs inside the visitor's browser tab, so there is nothing to keep online.
- The compiled WASM module (`web/src/wasm/pkg/pc_wasm_bg.wasm`, ~1.45 MB raw / ~556 KB gzip) and its JS/TS glue are **committed into git** (we removed wasm-pack's default `*` `.gitignore`).
- `npm run build` in `web/` runs `tsc --noEmit && vite build` — TypeScript + Vite only. Vite emits `.wasm` as a separate hashed binary asset under `dist/assets/` (`assetsInlineLimit: 0`) with no Rust toolchain needed.
- Node requirement: **Node 22** (`engines.node = ">=22.0.0"`, `netlify.toml` `NODE_VERSION = "22"`). Vite 8 requires modern Node 20.19+/22.12+; pinning Node 22 avoids build-image defaults that are too old.

---

## Option 1 — Netlify (recommended easiest config auto-detect)

### Via Netlify dashboard

1. Push repo to GitHub (`main` branch).
2. Netlify → **Add new site → Import an existing project** → pick `Jai-loading/private_compute`.
3. Netlify reads root [`netlify.toml`](../netlify.toml) automatically:
   - **Base directory:** `web`
   - **Build command:** `npm ci && npm run build`
   - **Publish directory:** `dist` (Netlify resolves relative to base → `web/dist`)
   - **Node version:** `22`
   - Redirects (`/* -> /index.html` 200), security headers, immutable cache headers on hashed WASM assets already configured.
4. Click **Deploy**. No environment variables are required.

### Via Netlify CLI

```bash
# From repository root (first deploy: choose "create & configure a new project")
npx netlify-cli deploy --prod
# netlify-cli honors netlify.toml build.base = "web" when run from repo root.
```

---

## Option 2 — Vercel (two supported setups)

### Setup A — Repository root (`vercel.json` committed)

Keep Vercel **Root Directory** at the repository root (`.`). Root [`vercel.json`](../vercel.json) tells Vercel:

- `installCommand`: `cd web && npm ci`
- `buildCommand`: `cd web && npm run build`
- `outputDirectory`: `web/dist`
- `framework`: `null` (we explicitly run Vite build ourselves)
- SPA rewrite `/(.*) -> /index.html` (Vercel serves static files like `assets/*.wasm` and `assets/index-*.js` from filesystem **before** applying `rewrites`) and security headers.

### Setup B — Dashboard Root Directory set to `web`

If you set **Root Directory = `web`** in Vercel project settings, Vercel ignores root `vercel.json` and uses [`web/vercel.json`](../web/vercel.json) (`framework: "vite"`, build `npm run build`, output `dist`). Do **not** mix Setup A with Root Directory `web` unless you remove root `vercel.json` — pick one consistently.

### Via Vercel CLI

```bash
# Run from repo root using committed root vercel.json (Root Directory '.')
npx vercel --prod
```

---

## Rebuilding WASM when Rust code changes

Normally **do not run this on Vercel/Netlify** (they don't need to). Run locally after editing Rust:

```bash
# Requires rustup (any host target for wasm32) + wasm-pack
bash scripts/build-wasm.sh
# Equivalent manual command:
# (cd crates/wasm && wasm-pack build --release --target web --out-dir ../../web/src/wasm/pkg)
# rm -f web/src/wasm/pkg/.gitignore

npm run test:wasm       # pure-Node smoke assertions against the committed .wasm (no npm install needed!)
cd web && npm run build # ensure TypeScript + bundler still pass
git add web/src/wasm/pkg && git commit -m "Rebuild WASM bridge"
```

---

## Post-deployment verification checklist

After Vercel/Netlify gives you a public HTTPS URL:

1. Open the site in an incognito window — confirm the loading spinner transitions to **Live Threat Lab** (WASM instantiated over HTTP).
2. Click **Clean baseline** → expect `RELEASE` badge and green trust-score gauge (100).
3. Click **Toxic combination** → expect `DEFER` badge and `toxic_combination_active` reason code.
4. Open **Offline Verifier** → run **Tampered scope label** sample → expect `BUNDLE REJECTED` on `result_signature`.
   Then open browser DevTools → **Network → Offline** (throttle to Offline) and click **Clean release** sample → it still verifies **locally with zero network requests** (demonstrates genuine client-side attestation verification — strong C5:2026 OPS-33 "verify evidence yourself" talking point).
5. Open **Evaluation** → click **Run live WASM benchmark** → confirm live timings appear from the visitor's browser engine.

## Troubleshooting

- **`tsc` fails on Vercel/Netlify but worked locally:** ensure Node 22 is used (`NODE_VERSION=22` env var in dashboard) and clean caches ("Clear cache and deploy"). `npm ci` enforces `package-lock.json` sync — don't edit `package.json` on the host.
- **`Invalid rewrite source` on Vercel:** we use plain `/(.*)` (not negative lookaheads), which Vercel's router supports natively.
- **WASM MIME type warning (`incorrect response MIME type`):** our configs also set `Content-Type: application/wasm` for `.wasm` assets, and wasm-bindgen falls back to `arrayBuffer` instantiation when streaming compilation can't use `application/wasm`.
