//! Live in-WASM benchmark runner. Uses cross-platform monotonic clock:
//! - wasm32: `js_sys::Date::now()` (JS timer quantization ~1ms) -> batch sizes amortize timer ticks.
//! - native: `std::time::Instant` origin -> tests and benchmarks can run natively too.

use attest::cose::{parse_cose_sign1, verify_cose_signature};
use attest::posture::PostureClaims;
use attest::util::hex_decode;
use attest::x509::verifying_key_from_cert;
use dev_nsm::enclave::{ComputeOperation, EnclaveInstance};
use serde::Serialize;
use trust_broker::broker::TrustBroker;
use trust_broker::{PolicyConfig, ThreatModelMode};

#[derive(Debug, Clone, Serialize)]
pub struct WasmBenchSeries {
    pub name: String,
    pub description: String,
    pub batches: usize,
    pub batch_size: usize,
    pub mean_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WasmBenchReport {
    pub runtime: String,
    pub methodology: String,
    pub series: Vec<WasmBenchSeries>,
    pub note: String,
}

#[cfg(target_arch = "wasm32")]
fn monotonic_ms() -> f64 {
    js_sys::Date::now()
}

#[cfg(not(target_arch = "wasm32"))]
fn monotonic_ms() -> f64 {
    use std::sync::OnceLock;
    use std::time::Instant;
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_secs_f64() * 1000.0
}

fn summarize(
    name: &str,
    description: &str,
    batch_size: usize,
    mut per_op_ms: Vec<f64>,
) -> WasmBenchSeries {
    per_op_ms.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = per_op_ms.len().max(1);
    let mean = per_op_ms.iter().sum::<f64>() / n as f64;
    let pct = |p: f64| per_op_ms[(((p / 100.0) * ((n - 1) as f64)).round() as usize).min(n - 1)];
    let r3 = |x: f64| (x * 1000.0).round() / 1000.0;
    WasmBenchSeries {
        name: name.to_string(),
        description: description.to_string(),
        batches: n,
        batch_size,
        mean_ms: r3(mean),
        p50_ms: r3(pct(50.0)),
        p95_ms: r3(pct(95.0)),
    }
}

const BENCH_NOW: u64 = 1_793_361_600_000;

#[allow(unused_must_use)]
pub fn run_wasm_benchmarks() -> WasmBenchReport {
    let world = dev_nsm::vectors::FixtureWorld::deterministic();
    let now = BENCH_NOW;
    let sk = dev_nsm::vectors::FixtureWorld::default_enclave_secret();
    let nonce = b"wasm-bench-nonce-32bytes-padded!!";
    let quote = world.make_quote(&sk, nonce, now - 100, &world.good_pcrs);
    let parsed = parse_cose_sign1(&quote).unwrap();
    let pl = attest::payload::decode_nitro_payload(&parsed.payload).unwrap();
    let leaf_vk = verifying_key_from_cert(&pl.certificate).unwrap();

    let mut series = Vec::new();

    // 1. ES384 COSE verify (batch 20)
    {
        let bs = 20usize;
        let nb = 12usize;
        let mut means = Vec::new();
        for _ in 0..nb {
            let t0 = monotonic_ms();
            for _ in 0..bs {
                std::hint::black_box(verify_cose_signature(&parsed, &leaf_vk));
            }
            means.push((monotonic_ms() - t0) / bs as f64);
        }
        series.push(summarize(
            "WASM ES384 COSE signature verify",
            "Sig_structure build + P-384 ES384 verify (batched 20 ops)",
            bs,
            means,
        ));
    }

    // 2. Full quote verify (batch 20)
    {
        let bs = 20usize;
        let nb = 10usize;
        let mut means = Vec::new();
        for _ in 0..nb {
            let t0 = monotonic_ms();
            for _ in 0..bs {
                std::hint::black_box(attest::verify::verify_quote(
                    &quote,
                    nonce,
                    &world.quote_policy,
                    now,
                ));
            }
            means.push((monotonic_ms() - t0) / bs as f64);
        }
        series.push(summarize(
            "WASM full quote verify",
            "Chain to pinned root + COSE ES384 + PCR/nonce/timestamp/TCB checks",
            bs,
            means,
        ));
    }

    // 3. Full posture verify (batch 20)
    {
        let claims = PostureClaims::clean(
            &world.nsm.module_id,
            &world.nsm.module_id,
            &world.pcr3(),
            now - 100,
        );
        let ptoken = world.posture.emit(&claims);
        let bs = 20usize;
        let nb = 10usize;
        let mut means = Vec::new();
        for _ in 0..nb {
            let t0 = monotonic_ms();
            for _ in 0..bs {
                std::hint::black_box(attest::verify::verify_posture(
                    &ptoken,
                    &world.posture_policy,
                    now,
                ));
            }
            means.push((monotonic_ms() - t0) / bs as f64);
        }
        series.push(summarize(
            "WASM full posture verify",
            "Posture COSE ES384 + separate posture root chain + issuer + TTL checks",
            bs,
            means,
        ));
    }

    // 4. Broker request_key_release (batch 5, pre-issued nonces & pre-signed quotes)
    {
        let bs = 5usize;
        let nb = 10usize;
        let total = bs * nb + bs; // warmup batch + measured batches
        let mut broker = TrustBroker::new(
            world.quote_policy.clone(),
            world.posture_policy.clone(),
            PolicyConfig::default(),
            ThreatModelMode::HonestButCuriousProvider,
            [0xD1u8; 32],
        );
        let mut pre = Vec::with_capacity(total);
        for _ in 0..total {
            let ch = broker.issue_challenge(now);
            let nbq = hex_decode(&ch.nonce_hex).unwrap();
            let q = world.nsm.issue_quote(
                &world.good_pcrs,
                &sk.public_key().to_sec1_bytes(),
                &nbq,
                now - 100,
            );
            pre.push((ch.nonce_hex, q));
        }
        let claims = PostureClaims::clean(
            &world.nsm.module_id,
            &world.nsm.module_id,
            &world.pcr3(),
            now - 100,
        );
        let ptoken = world.posture.emit(&claims);
        let mut means = Vec::new();
        for batch in 0..=nb {
            let start = batch * bs;
            let t0 = monotonic_ms();
            for j in 0..bs {
                let (nh, q) = &pre[start + j];
                std::hint::black_box(broker.request_key_release(nh, q, &ptoken, now, None));
            }
            let per = (monotonic_ms() - t0) / bs as f64;
            if batch > 0 {
                means.push(per);
            }
        }
        series.push(summarize("WASM broker key-release gate", "TrustBroker::request_key_release (pre-issued challenge & quote; fresh ECDH/AES wrap per call)", bs, means));
    }

    // 5. Offline bundle verify (batch 5) — bundle produced once on a fresh local flow
    {
        let mut broker = TrustBroker::new(
            world.quote_policy.clone(),
            world.posture_policy.clone(),
            PolicyConfig::default(),
            ThreatModelMode::HonestButCuriousProvider,
            [0xD2u8; 32],
        );
        let vct = broker.seal_dataset_for_vault(
            &serde_json::to_vec(&dev_nsm::dataset::sample_payroll_dataset()).unwrap(),
        );
        let mut enc =
            EnclaveInstance::new(&world.nsm.module_id, sk.clone(), world.good_pcrs.clone());
        let ch = broker.issue_challenge(now);
        let nb = hex_decode(&ch.nonce_hex).unwrap();
        let q = enc.request_quote(&world.nsm, &nb, now - 100);
        let pt = world.posture.emit(&PostureClaims::clean(
            &world.nsm.module_id,
            &world.nsm.module_id,
            &world.pcr3(),
            now - 100,
        ));
        let resp = broker.request_key_release(&ch.nonce_hex, &q, &pt, now, None);
        let sid = resp.session_id.clone().unwrap();
        enc.ingest_broker_response(&resp, now).unwrap();
        let bundle = enc
            .compute(&vct, ComputeOperation::FullRows, &sid, now + 100)
            .unwrap();

        let bs = 5usize;
        let nb = 10usize;
        let mut means = Vec::new();
        for _ in 0..nb {
            let t0 = monotonic_ms();
            for _ in 0..bs {
                std::hint::black_box(attest::bundle::verify_bundle(
                    &bundle,
                    &world.quote_policy,
                    None,
                ));
            }
            means.push((monotonic_ms() - t0) / bs as f64);
        }
        series.push(summarize(
            "WASM offline bundle verify",
            "Third-party offline AttestationBundle verification (no host contact)",
            bs,
            means,
        ));
    }

    WasmBenchReport {
        runtime: if cfg!(target_arch = "wasm32") { "WebAssembly in browser JS engine".to_string() } else { "Native Rust test run".to_string() },
        methodology: "Batch timing via monotonic clock: each measurement times a batch of B identical operations and divides elapsed ms by B to amortize timer quantization (~1ms for JS Date.now() in browsers). Warmup batch excluded. Does not mutate your interactive Trust Lab session state.".into(),
        series,
        note: "Compare with native release benchmarks in eval/benchmarks.json. WASM numbers vary by browser engine and hardware; never mixed into native tables.".into(),
    }
}
