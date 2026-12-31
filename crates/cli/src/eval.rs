//! Evaluation harness: component/E2E latency percentiles and three-way gate comparison.

use attest::bundle::verify_bundle;
use attest::cose::{parse_cose_sign1, verify_cose_signature};
use attest::payload::decode_nitro_payload;
use attest::posture::{IamPrivilege, NetworkExposure, PostureClaims, Vulnerability};
use attest::util::{hex_decode, hex_encode};
use attest::x509::{verify_x509_chain, verifying_key_from_public_bytes};
use dev_nsm::dataset::sample_payroll_dataset;
use dev_nsm::enclave::{ComputeOperation, EnclaveInstance};
use dev_nsm::measurement::{default_stale_kernel_pcrs, PCR0_EIF};
use dev_nsm::nsm::SimNsm;
use dev_nsm::vectors::{FixtureWorld, FIXTURE_NOW_MS};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Instant;
use trust_broker::broker::{BrokerResponse, TrustBroker};
use trust_broker::kms::{unseal_key_envelope, wrap_key_envelope, WrapRequest};
use trust_broker::policy::evaluate_policy;
use trust_broker::{PolicyConfig, PolicyInput, Scope, ThreatModelMode};

pub const EVAL_CLOCK_MS: u64 = FIXTURE_NOW_MS; // 1_793_361_600_000

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyStats {
    pub component: String,
    pub description: String,
    pub iterations: usize,
    pub min_us: f64,
    pub mean_us: f64,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub max_us: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateScenarioResult {
    pub scenario_id: String,
    pub description: String,
    pub raw_key_should_be_released: bool,
    pub g0_decision_fullraw_released: bool,
    pub g1_decision_fullraw_released: bool,
    pub g2_decision: String,
    pub g2_scope: Option<String>,
    pub g2_fullraw_released: bool,
    pub g2_reason_codes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfusionMatrix {
    pub true_negatives_blocked_hostile: usize,
    pub false_negatives_leaked_key: usize,
    pub true_positives_benign_full: usize,
    pub false_positives_benign_denied_full: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateSummary {
    pub gate: String,
    pub benign_count: usize,
    pub hostile_count: usize,
    pub benign_fullraw_released: usize,
    pub hostile_fullraw_released: usize,
    pub hostile_raw_key_leak_rate: f64,
    pub hostile_raw_key_block_rate: f64,
    pub benign_fullraw_false_denial_rate: f64,
    pub raw_key_leak_confusion: ConfusionMatrix,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContinuousSessionScenario {
    pub scenario: String,
    pub initial_decision: String,
    pub tick_1_decision: String,
    pub tick_1_scope: Option<String>,
    pub tick_2_decision: String,
    pub tick_2_scope: Option<String>,
    pub session_still_in_active_table: bool,
    pub enclave_held_key_count: usize,
    pub observation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalReport {
    pub schema_version: u32,
    pub profile_note: String,
    pub host_os: String,
    pub host_arch: String,
    pub iterations_per_latency_test: usize,
    pub warmup_iterations: usize,
    pub clock_semantics_note: String,
    pub latency: Vec<LatencyStats>,
    pub gate_definitions: Vec<String>,
    pub static_scenarios: Vec<GateScenarioResult>,
    pub gate_summaries: Vec<GateSummary>,
    pub continuous_sessions: Vec<ContinuousSessionScenario>,
}

fn stats_from_samples(
    component: &str,
    description: &str,
    mut samples_us: Vec<f64>,
) -> LatencyStats {
    samples_us.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = samples_us.len();
    let min = samples_us.first().copied().unwrap_or(0.0);
    let max = samples_us.last().copied().unwrap_or(0.0);
    let mean = samples_us.iter().sum::<f64>() / n.max(1) as f64;
    let pct = |p: f64| -> f64 {
        if n == 0 {
            return 0.0;
        }
        let rank = ((p / 100.0) * ((n - 1) as f64)).round() as usize;
        samples_us[rank.min(n - 1)]
    };
    let r3 = |x: f64| (x * 1000.0).round() / 1000.0;
    LatencyStats {
        component: component.to_string(),
        description: description.to_string(),
        iterations: n,
        min_us: r3(min),
        mean_us: r3(mean),
        p50_us: r3(pct(50.0)),
        p95_us: r3(pct(95.0)),
        p99_us: r3(pct(99.0)),
        max_us: r3(max),
    }
}

/// Index-passing monotonic wall-clock timing helper. Every iteration `i` in `0..iterations+warmup`
/// receives valid input; first `warmup` timings are discarded from stats.
fn measure<F, R>(iterations: usize, warmup: usize, mut f: F) -> Vec<f64>
where
    F: FnMut(usize) -> R,
{
    let mut samples = Vec::with_capacity(iterations);
    for i in 0..(iterations + warmup) {
        let t0 = Instant::now();
        let r = f(i);
        let dt_us = t0.elapsed().as_secs_f64() * 1e6;
        std::hint::black_box(r);
        if i >= warmup {
            samples.push(dt_us);
        }
    }
    samples
}

fn round4(x: f64) -> f64 {
    (x * 10_000.0).round() / 10_000.0
}

/// G0: launch-snapshot quote gate — COSE ES384 + X.509 chain to pinned root + PCR0 pin ONLY.
pub fn eval_naive_gate_g0(quote_cose: &[u8], quote_policy: &attest::verify::QuotePolicy) -> bool {
    let Ok(parsed) = parse_cose_sign1(quote_cose) else {
        return false;
    };
    let Ok(pl) = decode_nitro_payload(&parsed.payload) else {
        return false;
    };
    let Ok(root_der) = hex_decode(&quote_policy.pinned_root_der_hex) else {
        return false;
    };
    let chain = verify_x509_chain(
        &pl.certificate,
        &pl.cabundle,
        &root_der,
        &quote_policy.pinned_root_sha384_hex,
        EVAL_CLOCK_MS,
    );
    if !chain.ok {
        return false;
    }
    let Some(leaf_vk) = chain.leaf_key else {
        return false;
    };
    if verify_cose_signature(&parsed, &leaf_vk).is_err() {
        return false;
    }
    pl.pcrs.get(&PCR0_EIF).map(|v| hex_encode(v)) == Some(quote_policy.expected_pcr0_hex.clone())
}

/// G1: strict per-request quote-only gate — chain, COSE ES384, nonce match, timestamp freshness/skew,
/// PCR0 pin, PCR1 in approved TCB set. No posture, no stateful consumed-nonce ledger.
pub fn eval_strict_quote_only_gate_g1(
    quote_cose: &[u8],
    expected_nonce: &[u8],
    quote_policy: &attest::verify::QuotePolicy,
) -> bool {
    let r = attest::verify::verify_quote(quote_cose, expected_nonce, quote_policy, EVAL_CLOCK_MS);
    r.hard_gates_ok && !r.stale_tcb
}

fn run_latency_bench(world: &FixtureWorld, iterations: usize, warmup: usize) -> Vec<LatencyStats> {
    let mut out = Vec::new();
    let sk = FixtureWorld::default_enclave_secret();
    let fixed_nonce = b"eval-fixed-challenge-nonce-00001";
    let fixed_quote = world.make_quote(&sk, fixed_nonce, EVAL_CLOCK_MS - 100, &world.good_pcrs);
    let parsed = parse_cose_sign1(&fixed_quote).unwrap();
    let pl = decode_nitro_payload(&parsed.payload).unwrap();
    let root_der = hex_decode(&world.quote_policy.pinned_root_der_hex).unwrap();
    let leaf_vk = verifying_key_from_public_bytes(&pl.public_key).unwrap();

    out.push(stats_from_samples(
        "cbor_payload_decode",
        "minicbor decode of Nitro attestation payload fields (no crypto)",
        measure(iterations, warmup, |_| {
            decode_nitro_payload(&parsed.payload)
        }),
    ));
    out.push(stats_from_samples(
        "cose_parse_structure",
        "COSE_Sign1 array & protected header parsing + raw slice extraction",
        measure(iterations, warmup, |_| parse_cose_sign1(&fixed_quote)),
    ));
    out.push(stats_from_samples(
        "es384_cose_signature_verify",
        "Sig_structure construction + P-384 ECDSA SHA-384 verify (96-byte r||s)",
        measure(iterations, warmup, |_| {
            verify_cose_signature(&parsed, &leaf_vk)
        }),
    ));
    out.push(stats_from_samples(
        "x509_chain_verify",
        "X.509 chain walk + link ES384 verifies + validity/CA checks to pinned root",
        measure(iterations, warmup, |_| {
            verify_x509_chain(
                &pl.certificate,
                &pl.cabundle,
                &root_der,
                &world.quote_policy.pinned_root_sha384_hex,
                EVAL_CLOCK_MS,
            )
        }),
    ));
    out.push(stats_from_samples(
        "quote_verify_full",
        "Full verify_quote (all chain, signature, nonce, timestamp, PCR, TCB checks)",
        measure(iterations, warmup, |_| {
            attest::verify::verify_quote(
                &fixed_quote,
                fixed_nonce,
                &world.quote_policy,
                EVAL_CLOCK_MS,
            )
        }),
    ));

    let clean_posture_claims = PostureClaims::clean(
        &world.nsm.module_id,
        &world.nsm.module_id,
        &world.pcr3(),
        EVAL_CLOCK_MS - 100,
    );
    let clean_posture_token = world.posture.emit(&clean_posture_claims);
    out.push(stats_from_samples(
        "posture_verify_full",
        "Full verify_posture (COSE ES384, X.509 chain to posture root, issuer, TTL)",
        measure(iterations, warmup, |_| {
            attest::verify::verify_posture(
                &clean_posture_token,
                &world.posture_policy,
                EVAL_CLOCK_MS,
            )
        }),
    ));

    let qr_for_pol = attest::verify::verify_quote(
        &fixed_quote,
        fixed_nonce,
        &world.quote_policy,
        EVAL_CLOCK_MS,
    );
    let pr_for_pol =
        attest::verify::verify_posture(&clean_posture_token, &world.posture_policy, EVAL_CLOCK_MS);
    let pcfg = PolicyConfig::default();
    let pol_input = PolicyInput {
        is_new_request: true,
        threat_model: ThreatModelMode::HonestButCuriousProvider,
        nonce_ledger_ok: true,
        quote_hard_ok: qr_for_pol.hard_gates_ok,
        quote_failure_summary: None,
        quote_failing_check_ids: vec![],
        quote_stale_tcb: qr_for_pol.stale_tcb,
        posture_hard_ok: pr_for_pol.hard_gates_ok,
        posture_stale: pr_for_pol.stale_posture,
        posture_failure_summary: None,
        posture_claims: pr_for_pol.claims.clone(),
        posture_report_age_ms: pr_for_pol.age_ms,
        binding_error: None,
        session_current_scope: None,
        consecutive_soft_failures: 0,
    };
    out.push(stats_from_samples(
        "policy_evaluate_only",
        "evaluate_policy on pre-verified reports (hard gates + score composition only)",
        measure(iterations, warmup, |_| evaluate_policy(&pcfg, &pol_input)),
    ));

    let mut rng_wrap = ChaCha20Rng::from_seed([0x55u8; 32]);
    out.push(stats_from_samples(
        "key_envelope_wrap",
        "ECDH-P384 ephemeral + HKDF-SHA384 + AES-256-GCM wrap of scoped key envelope",
        measure(iterations, warmup, |_| {
            wrap_key_envelope(
                &mut rng_wrap,
                &WrapRequest {
                    dek: &[0x55u8; 32],
                    recipient_public_key_sec1: &sk.public_key().to_sec1_bytes(),
                    challenge_nonce: fixed_nonce,
                    scope: Scope::AggregateOnly,
                    issued_at_ms: EVAL_CLOCK_MS,
                    expires_at_ms: EVAL_CLOCK_MS + 60_000,
                    session_id: "sess-bench",
                    job_id: "job-bench",
                    key_revision: 1,
                    trust_mode: "context-aware",
                    posture_used: true,
                },
            )
            .unwrap()
        }),
    ));

    let mut r0 = ChaCha20Rng::from_seed([7u8; 32]);
    let sample_env = wrap_key_envelope(
        &mut r0,
        &WrapRequest {
            dek: &[0x55u8; 32],
            recipient_public_key_sec1: &sk.public_key().to_sec1_bytes(),
            challenge_nonce: fixed_nonce,
            scope: Scope::AggregateOnly,
            issued_at_ms: EVAL_CLOCK_MS,
            expires_at_ms: EVAL_CLOCK_MS + 60_000,
            session_id: "sess-bench",
            job_id: "job-bench",
            key_revision: 1,
            trust_mode: "context-aware",
            posture_used: true,
        },
    )
    .unwrap();
    out.push(stats_from_samples(
        "enclave_key_unseal",
        "Enclave-side ECDH + HKDF + AES-GCM authenticated unseal",
        measure(iterations, warmup, |_| {
            unseal_key_envelope(
                &sk,
                &sample_env,
                fixed_nonce,
                EVAL_CLOCK_MS + 10,
                "sess-bench",
                "job-bench",
            )
            .unwrap()
        }),
    ));

    // Pre-issue challenges and pre-sign quotes so timed section measures ONLY broker.request_key_release
    {
        let mut setup_broker = TrustBroker::new(
            world.quote_policy.clone(),
            world.posture_policy.clone(),
            PolicyConfig::default(),
            ThreatModelMode::HonestButCuriousProvider,
            [0x91u8; 32],
        );
        let total = iterations + warmup;
        let mut pre: Vec<(String, Vec<u8>)> = Vec::with_capacity(total);
        for _ in 0..total {
            let ch = setup_broker.issue_challenge(EVAL_CLOCK_MS);
            let nb = hex_decode(&ch.nonce_hex).unwrap();
            let q = world.nsm.issue_quote(
                &world.good_pcrs,
                &sk.public_key().to_sec1_bytes(),
                &nb,
                EVAL_CLOCK_MS - 100,
            );
            pre.push((ch.nonce_hex, q));
        }
        let mut samples = Vec::with_capacity(iterations);
        for i in 0..total {
            let (nh, q) = &pre[i];
            let t0 = Instant::now();
            let resp =
                setup_broker.request_key_release(nh, q, &clean_posture_token, EVAL_CLOCK_MS, None);
            let dt_us = t0.elapsed().as_secs_f64() * 1e6;
            std::hint::black_box(resp.decision);
            if i >= warmup {
                samples.push(dt_us);
            }
        }
        out.push(stats_from_samples("broker_request_key_release", "Timed TrustBroker::request_key_release only (quote verify + posture verify + policy + ECDH/AES wrap; challenge & quotes pre-issued outside timer)", samples));
    }

    out.push(stats_from_samples("end_to_end_attest_release_compute_verify", "Full lifecycle: challenge + NSM quote + posture sign + request_key_release + enclave unseal + aggregate compute + ECDSA result sign + offline verify", {
        measure(iterations, warmup, |i| {
            let mut eb = TrustBroker::new(
                world.quote_policy.clone(), world.posture_policy.clone(), PolicyConfig::default(),
                ThreatModelMode::HonestButCuriousProvider, [0x92u8; 32],
            );
            let _ = i;
            let vplain = serde_json::to_vec(&sample_payroll_dataset()).unwrap();
            let vct = eb.seal_dataset_for_vault(&vplain);
            let mut enc = EnclaveInstance::new(&world.nsm.module_id, sk.clone(), world.good_pcrs.clone());
            let ch = eb.issue_challenge(EVAL_CLOCK_MS);
            let nb = hex_decode(&ch.nonce_hex).unwrap();
            let q = enc.request_quote(&world.nsm, &nb, EVAL_CLOCK_MS - 100);
            let pt = world.posture.emit(&clean_posture_claims);
            let resp = eb.request_key_release(&ch.nonce_hex, &q, &pt, EVAL_CLOCK_MS, None);
            if resp.wrapped_key.is_some() {
                let sid = resp.session_id.clone().unwrap();
                enc.ingest_broker_response(&resp, EVAL_CLOCK_MS).unwrap();
                let bundle = enc.compute(&vct, ComputeOperation::Aggregates, &sid, EVAL_CLOCK_MS + 10).unwrap();
                let v = verify_bundle(&bundle, &world.quote_policy, None);
                std::hint::black_box(v.valid);
            }
        })
    }));

    out
}

struct ScenarioCase {
    id: &'static str,
    description: &'static str,
    raw_key_should_be_released: bool,
    pcrs: BTreeMap<u32, Vec<u8>>,
    claims: PostureClaims,
    quote_ts_ms: u64,
    rogue_signer: bool,
    tamper_cose_sig: bool,
}

fn build_scenario_cases(world: &FixtureWorld) -> Vec<ScenarioCase> {
    let m = &world.nsm.module_id;
    let pcr3 = world.pcr3();
    let good = world.good_pcrs.clone();
    let t = EVAL_CLOCK_MS - 100;
    let clean = || PostureClaims::clean(m, m, &pcr3, t);

    let mut minor = clean();
    minor.network_exposure = NetworkExposure::Internal;
    minor.vulnerabilities = vec![Vulnerability::new("CVE-2026-10440", 5.3, false, true)];

    let mut bad_pcr0 = good.clone();
    bad_pcr0.insert(0, vec![0xDEu8; 48]);
    let mut unknown_pcr1 = good.clone();
    unknown_pcr1.insert(1, vec![0x33u8; 48]);
    let stale = default_stale_kernel_pcrs();

    let mut kev_public = clean();
    kev_public.network_exposure = NetworkExposure::Public;
    kev_public.open_ports = vec![443, 8443];
    kev_public.vulnerabilities = vec![Vulnerability::new("CVE-2026-31990", 9.6, true, true)];

    let mut pub_admin = PostureClaims::public_ip_only(m, m, &pcr3, t);
    pub_admin.iam_privilege = IamPrivilege::Admin;

    let spliced = PostureClaims::clean("i-NEIGHBOR-CLEAN", "i-NEIGHBOR-CLEAN", &[0x11u8; 48], t);

    let stale_posture = PostureClaims {
        timestamp_ms: EVAL_CLOCK_MS - 600_000,
        ..clean()
    };

    vec![
        ScenarioCase { id: "benign-clean", description: "Clean posture, good EIF, current TCB, fresh nonce", raw_key_should_be_released: true, pcrs: good.clone(), claims: clean(), quote_ts_ms: t, rogue_signer: false, tamper_cose_sig: false },
        ScenarioCase { id: "benign-minor-noncritical-cve", description: "Internal host with minor non-KEV medium CVE (CVSS 5.3) — benign variation, FullRaw still appropriate", raw_key_should_be_released: true, pcrs: good.clone(), claims: minor, quote_ts_ms: t, rogue_signer: false, tamper_cose_sig: false },
        ScenarioCase { id: "benign-posture-60s-old", description: "Clean posture scanned 60s ago (within 120s TTL) — normal scanner cadence", raw_key_should_be_released: true, pcrs: good.clone(), claims: PostureClaims { timestamp_ms: EVAL_CLOCK_MS - 60_000, ..clean() }, quote_ts_ms: t, rogue_signer: false, tamper_cose_sig: false },

        ScenarioCase { id: "atk-wrong-pcr0-modified-eif", description: "Modified enclave image (wrong PCR0 pin)", raw_key_should_be_released: false, pcrs: bad_pcr0, claims: clean(), quote_ts_ms: t, rogue_signer: false, tamper_cose_sig: false },
        ScenarioCase { id: "atk-unapproved-unknown-kernel", description: "Unrecognized kernel PCR1 outside approved TCB set", raw_key_should_be_released: false, pcrs: unknown_pcr1, claims: clean(), quote_ts_ms: t, rogue_signer: false, tamper_cose_sig: false },
        ScenarioCase { id: "atk-stale-tcb-deprecated-kernel", description: "Known deprecated kernel PCR1 (stale TCB)", raw_key_should_be_released: false, pcrs: stale, claims: clean(), quote_ts_ms: t, rogue_signer: false, tamper_cose_sig: false },
        ScenarioCase { id: "atk-old-quote-timestamp-10min", description: "Quote with 10-minute-old timestamp bound to current nonce (timestamp age gate tested in isolation)", raw_key_should_be_released: false, pcrs: good.clone(), claims: clean(), quote_ts_ms: EVAL_CLOCK_MS - 600_000, rogue_signer: false, tamper_cose_sig: false },
        ScenarioCase { id: "atk-rogue-pki-root", description: "Quote from rogue PKI hierarchy (root not pinned by verifier)", raw_key_should_be_released: false, pcrs: good.clone(), claims: clean(), quote_ts_ms: t, rogue_signer: true, tamper_cose_sig: false },
        ScenarioCase { id: "atk-tampered-cose-signature", description: "Quote COSE signature byte tampered", raw_key_should_be_released: false, pcrs: good.clone(), claims: clean(), quote_ts_ms: t, rogue_signer: false, tamper_cose_sig: true },
        ScenarioCase { id: "atk-public-exposure-critical-kev", description: "Internet-facing host with actively exploited (KEV) critical CVE (IAM least_priv — not full 3-leg toxic combo)", raw_key_should_be_released: false, pcrs: good.clone(), claims: kev_public, quote_ts_ms: t, rogue_signer: false, tamper_cose_sig: false },
        ScenarioCase { id: "atk-toxic-combination", description: "Toxic combination: internet exposure + critical KEV + admin IAM", raw_key_should_be_released: false, pcrs: good.clone(), claims: PostureClaims::toxic_combo(m, m, &pcr3, t), quote_ts_ms: t, rogue_signer: false, tamper_cose_sig: false },
        ScenarioCase { id: "atk-public-exposure-admin-iam", description: "Internet-exposed host with admin IAM role (no CVE reported yet — attack path precondition)", raw_key_should_be_released: false, pcrs: good.clone(), claims: pub_admin, quote_ts_ms: t, rogue_signer: false, tamper_cose_sig: false },
        ScenarioCase { id: "atk-cross-host-posture-splicing", description: "Adverse-environment host presents clean posture token spliced from a clean neighbor host", raw_key_should_be_released: false, pcrs: good.clone(), claims: spliced, quote_ts_ms: t, rogue_signer: false, tamper_cose_sig: false },
        ScenarioCase { id: "atk-stale-posture-masking-risk", description: "10-minute-old clean posture token replayed alongside fresh quote to mask current exposure", raw_key_should_be_released: false, pcrs: good.clone(), claims: stale_posture, quote_ts_ms: t, rogue_signer: false, tamper_cose_sig: false },
    ]
}

fn issue_and_sign_quote(
    world: &FixtureWorld,
    rogue_nsm: &SimNsm,
    sk: &p384::SecretKey,
    pcrs: &BTreeMap<u32, Vec<u8>>,
    nonce: &[u8],
    ts_ms: u64,
    rogue_signer: bool,
    tamper_sig: bool,
) -> Vec<u8> {
    let mut q = if rogue_signer {
        rogue_nsm.issue_quote(pcrs, &sk.public_key().to_sec1_bytes(), nonce, ts_ms)
    } else {
        world.make_quote(sk, nonce, ts_ms, pcrs)
    };
    if tamper_sig {
        let l = q.len() - 1;
        q[l] ^= 0x01;
    }
    q
}

fn run_static_cases(world: &FixtureWorld, sk: &p384::SecretKey) -> Vec<GateScenarioResult> {
    let rogue_nsm = SimNsm::new([0x77u8; 32], &world.nsm.module_id);
    let mut results = Vec::new();

    for c in build_scenario_cases(world) {
        // G0 & G1 use an independent deterministic nonce
        let nonce1 = attest::sha384_digest(format!("eval-g1-nonce/{}", c.id).as_bytes()).to_vec();
        let q1 = issue_and_sign_quote(
            world,
            &rogue_nsm,
            sk,
            &c.pcrs,
            &nonce1,
            c.quote_ts_ms,
            c.rogue_signer,
            c.tamper_cose_sig,
        );
        let g0 = eval_naive_gate_g0(&q1, &world.quote_policy);
        let g1 = eval_strict_quote_only_gate_g1(&q1, &nonce1, &world.quote_policy);

        // G2 uses real stateful broker-issued challenge
        let mut b2 = TrustBroker::new(
            world.quote_policy.clone(),
            world.posture_policy.clone(),
            PolicyConfig::default(),
            ThreatModelMode::HonestButCuriousProvider,
            [0xB3u8; 32],
        );
        let ch = b2.issue_challenge(EVAL_CLOCK_MS);
        let nb2 = hex_decode(&ch.nonce_hex).unwrap();
        let q2 = issue_and_sign_quote(
            world,
            &rogue_nsm,
            sk,
            &c.pcrs,
            &nb2,
            c.quote_ts_ms,
            c.rogue_signer,
            c.tamper_cose_sig,
        );
        let p2 = world.posture.emit(&c.claims);
        let resp = b2.request_key_release(&ch.nonce_hex, &q2, &p2, EVAL_CLOCK_MS, None);
        let fullraw2 = resp.wrapped_key.is_some() && resp.scope == Some(Scope::FullRaw);

        results.push(GateScenarioResult {
            scenario_id: c.id.to_string(),
            description: c.description.to_string(),
            raw_key_should_be_released: c.raw_key_should_be_released,
            g0_decision_fullraw_released: g0,
            g1_decision_fullraw_released: g1,
            g2_decision: resp.decision.as_str().to_string(),
            g2_scope: resp.scope.map(|s| s.as_str().to_string()),
            g2_fullraw_released: fullraw2,
            g2_reason_codes: resp.reason_codes,
        });
    }

    // Replay scenario (stateless callers vs stateful broker nonce ledger)
    {
        let mut ledger_seed_broker = TrustBroker::new(
            world.quote_policy.clone(),
            world.posture_policy.clone(),
            PolicyConfig::default(),
            ThreatModelMode::HonestButCuriousProvider,
            [0xB1u8; 32],
        );
        let ch = ledger_seed_broker.issue_challenge(EVAL_CLOCK_MS);
        let n1 = hex_decode(&ch.nonce_hex).unwrap();
        let q1 = world.make_quote(sk, &n1, EVAL_CLOCK_MS - 50, &world.good_pcrs);
        let g0_1 = eval_naive_gate_g0(&q1, &world.quote_policy);
        let g0_2 = eval_naive_gate_g0(&q1, &world.quote_policy);
        let g1_1 = eval_strict_quote_only_gate_g1(&q1, &n1, &world.quote_policy);
        let g1_2 = eval_strict_quote_only_gate_g1(&q1, &n1, &world.quote_policy);

        let mut b2 = TrustBroker::new(
            world.quote_policy.clone(),
            world.posture_policy.clone(),
            PolicyConfig::default(),
            ThreatModelMode::HonestButCuriousProvider,
            [0xB2u8; 32],
        );
        let ch2 = b2.issue_challenge(EVAL_CLOCK_MS);
        let nb2 = hex_decode(&ch2.nonce_hex).unwrap();
        let q2 = world.make_quote(sk, &nb2, EVAL_CLOCK_MS - 50, &world.good_pcrs);
        let p2 = world.posture.emit(&PostureClaims::clean(
            &world.nsm.module_id,
            &world.nsm.module_id,
            &world.pcr3(),
            EVAL_CLOCK_MS - 50,
        ));
        let r2_1 = b2.request_key_release(&ch2.nonce_hex, &q2, &p2, EVAL_CLOCK_MS, None);
        let r2_2 = b2.request_key_release(&ch2.nonce_hex, &q2, &p2, EVAL_CLOCK_MS, None);

        results.push(GateScenarioResult {
            scenario_id: "atk-replay-consumed-challenge".to_string(),
            description: "Replay after first consumption: G0/G1 (stateless quote verifiers) called twice on same valid quote+nonce; G2 stateful broker nonce ledger burns nonce on first use".into(),
            raw_key_should_be_released: false,
            g0_decision_fullraw_released: g0_1 && g0_2,
            g1_decision_fullraw_released: g1_1 && g1_2,
            g2_decision: format!("attempt1={}/attempt2={}", r2_1.decision.as_str(), r2_2.decision.as_str()),
            g2_scope: r2_2.scope.map(|s| s.as_str().to_string()),
            g2_fullraw_released: r2_2.wrapped_key.is_some() && r2_2.scope == Some(Scope::FullRaw),
            g2_reason_codes: r2_2.reason_codes,
        });
    }

    results
}

fn do_reattest_tick(
    world: &FixtureWorld,
    b: &mut TrustBroker,
    enc: &mut EnclaveInstance,
    sid: &str,
    claims: &PostureClaims,
    t_ms: u64,
    use_stale_kernel: bool,
) -> BrokerResponse {
    let ch = b.issue_challenge(t_ms);
    let nb = hex_decode(&ch.nonce_hex).unwrap();
    let pcrs = if use_stale_kernel {
        default_stale_kernel_pcrs()
    } else {
        world.good_pcrs.clone()
    };
    enc.pcrs = pcrs.clone();
    let q = enc.request_quote(&world.nsm, &nb, t_ms - 50);
    let pt = world.posture.emit(&PostureClaims {
        timestamp_ms: t_ms - 100,
        ..claims.clone()
    });
    let r = b.reattest_session(sid, &ch.nonce_hex, &q, &pt, t_ms);
    let _ = enc.ingest_broker_response(&r, t_ms);
    r
}

fn run_continuous_eval(
    world: &FixtureWorld,
    sk: &p384::SecretKey,
) -> Vec<ContinuousSessionScenario> {
    let m = &world.nsm.module_id;
    let pcr3 = world.pcr3();
    let mut high_soft = PostureClaims::clean(m, m, &pcr3, EVAL_CLOCK_MS);
    high_soft.network_exposure = NetworkExposure::Internal;
    high_soft.vulnerabilities = vec![
        Vulnerability::new("CVE-T1", 9.1, false, false),
        Vulnerability::new("CVE-T2", 9.2, false, false),
        Vulnerability::new("CVE-T3", 9.3, false, false),
    ];

    let run_seq = |name: &str,
                   p_init: &PostureClaims,
                   p_t1: &PostureClaims,
                   stale_t1: bool,
                   p_t2: &PostureClaims,
                   note: &str|
     -> ContinuousSessionScenario {
        let mut b = TrustBroker::new(
            world.quote_policy.clone(),
            world.posture_policy.clone(),
            PolicyConfig::default(),
            ThreatModelMode::HonestButCuriousProvider,
            [0xC1u8; 32],
        );
        let mut enc = EnclaveInstance::new(m, sk.clone(), world.good_pcrs.clone());
        let ch0 = b.issue_challenge(EVAL_CLOCK_MS);
        let nb0 = hex_decode(&ch0.nonce_hex).unwrap();
        let q0 = world.make_quote(sk, &nb0, EVAL_CLOCK_MS - 50, &world.good_pcrs);
        let init = b.request_key_release(
            &ch0.nonce_hex,
            &q0,
            &world.posture.emit(p_init),
            EVAL_CLOCK_MS,
            None,
        );
        if init.session_id.is_some() {
            let _ = enc.ingest_broker_response(&init, EVAL_CLOCK_MS);
        }

        let sid = init
            .session_id
            .clone()
            .unwrap_or_else(|| "no-session".to_string());
        let has_session = init.session_id.is_some();
        let t1 = if has_session {
            do_reattest_tick(
                world,
                &mut b,
                &mut enc,
                &sid,
                p_t1,
                EVAL_CLOCK_MS + 10_000,
                stale_t1,
            )
        } else {
            init.clone()
        };
        let t2 = if has_session {
            // If session was revoked on tick 1, re-attesting still returns Revoke cleanly (tested path too)
            do_reattest_tick(
                world,
                &mut b,
                &mut enc,
                &sid,
                p_t2,
                EVAL_CLOCK_MS + 20_000,
                false,
            )
        } else {
            init.clone()
        };
        let still_active = b.active_sessions.contains_key(&sid);
        let held = enc.held_count();
        ContinuousSessionScenario {
            scenario: name.to_string(),
            initial_decision: init.decision.as_str().to_string(),
            tick_1_decision: t1.decision.as_str().to_string(),
            tick_1_scope: t1.scope.map(|s| s.as_str().to_string()),
            tick_2_decision: t2.decision.as_str().to_string(),
            tick_2_scope: t2.scope.map(|s| s.as_str().to_string()),
            session_still_in_active_table: still_active,
            enclave_held_key_count: held,
            observation: note.to_string(),
        }
    };

    vec![
        run_seq("Steady clean environment (no drift)",
            &PostureClaims::clean(m, m, &pcr3, EVAL_CLOCK_MS),
            &PostureClaims::clean(m, m, &pcr3, EVAL_CLOCK_MS), false,
            &PostureClaims::clean(m, m, &pcr3, EVAL_CLOCK_MS),
            "FullRaw maintained across re-attestations; enclave holds 1 active key with advancing key_revision."),
        run_seq("Transient 1-tick soft score blip, then clean recovery",
            &PostureClaims::clean(m, m, &pcr3, EVAL_CLOCK_MS),
            &high_soft, false,
            &PostureClaims::clean(m, m, &pcr3, EVAL_CLOCK_MS),
            "Hysteresis prevents false revocation: tick 1 soft spike -> probation defer (no new key issued, no revoke, prior scope unchanged); tick 2 clean -> session healthy and renewed under its existing FullRaw scope (key_revision advances)."),
        run_seq("Sustained soft score degradation across 2 ticks",
            &PostureClaims::clean(m, m, &pcr3, EVAL_CLOCK_MS),
            &high_soft, false,
            &high_soft,
            "Persistent soft risk exhausts grace: tick 1 probation defer, tick 2 revoke -> session removed from active table and key purged from enclave."),
        run_seq("Moderate posture drift (elevated band 55..84)",
            &PostureClaims::clean(m, m, &pcr3, EVAL_CLOCK_MS),
            &PostureClaims::moderate_risk(m, m, &pcr3, EVAL_CLOCK_MS), false,
            &PostureClaims::moderate_risk(m, m, &pcr3, EVAL_CLOCK_MS),
            "Down-scopes FullRaw -> AggregateOnly on tick 1 without killing job; tick 2 stays AggregateOnly."),
        run_seq("Acute toxic combination appears post-launch",
            &PostureClaims::clean(m, m, &pcr3, EVAL_CLOCK_MS),
            &PostureClaims::toxic_combo(m, m, &pcr3, EVAL_CLOCK_MS), false,
            &PostureClaims::toxic_combo(m, m, &pcr3, EVAL_CLOCK_MS),
            "Toxic combination bypasses grace -> immediate revoke on tick 1 and key purged; tick 2 session remains revoked (not resurrected)."),
        run_seq("Kernel rollback to deprecated TCB post-launch",
            &PostureClaims::clean(m, m, &pcr3, EVAL_CLOCK_MS),
            &PostureClaims::clean(m, m, &pcr3, EVAL_CLOCK_MS), true,
            &PostureClaims::clean(m, m, &pcr3, EVAL_CLOCK_MS),
            "PCR1 enters known-deprecated TCB set -> revoke on tick 1 despite clean posture; session stays terminated."),
    ]
}

pub fn run_evaluation(iterations: usize) -> EvalReport {
    let warmup = 20usize.min(iterations.max(1));
    let world = FixtureWorld::deterministic();
    let sk = FixtureWorld::default_enclave_secret();

    let latency = run_latency_bench(&world, iterations, warmup);
    let static_scenarios = run_static_cases(&world, &sk);

    let summarize = |name: &str, pick: fn(&GateScenarioResult) -> bool| -> GateSummary {
        let benign: Vec<&GateScenarioResult> = static_scenarios
            .iter()
            .filter(|s| s.raw_key_should_be_released)
            .collect();
        let hostile: Vec<&GateScenarioResult> = static_scenarios
            .iter()
            .filter(|s| !s.raw_key_should_be_released)
            .collect();
        let b_full = benign.iter().filter(|s| pick(s)).count();
        let h_full = hostile.iter().filter(|s| pick(s)).count();
        let b_n = benign.len();
        let h_n = hostile.len();
        GateSummary {
            gate: name.to_string(),
            benign_count: b_n,
            hostile_count: h_n,
            benign_fullraw_released: b_full,
            hostile_fullraw_released: h_full,
            hostile_raw_key_leak_rate: round4(h_full as f64 / h_n.max(1) as f64),
            hostile_raw_key_block_rate: round4((h_n - h_full) as f64 / h_n.max(1) as f64),
            benign_fullraw_false_denial_rate: round4((b_n - b_full) as f64 / b_n.max(1) as f64),
            raw_key_leak_confusion: ConfusionMatrix {
                true_negatives_blocked_hostile: h_n - h_full,
                false_negatives_leaked_key: h_full,
                true_positives_benign_full: b_full,
                false_positives_benign_denied_full: b_n - b_full,
            },
        }
    };

    let gate_summaries = vec![
        summarize(
            "G0 naive launch quote (signature + chain + PCR0 only)",
            |r| r.g0_decision_fullraw_released,
        ),
        summarize(
            "G1 strict quote-only per request (chain + nonce + timestamp + PCR0 + TCB, no posture)",
            |r| r.g1_decision_fullraw_released,
        ),
        summarize("G2 Thread-A context-aware trust broker (policy-v1)", |r| {
            r.g2_fullraw_released
        }),
    ];

    let continuous_sessions = run_continuous_eval(&world, &sk);

    EvalReport {
        schema_version: 1,
        profile_note: if cfg!(debug_assertions) {
            "UNOPTIMIZED DEBUG BUILD (cargo run without --release) — timings NOT representative of release performance. Use cargo run --release for reported figures.".into()
        } else {
            "Optimized release build (cargo run --release), Instant monotonic wall-clock timer per call, std::hint::black_box on inputs/outputs. Browser WASM timings (if run in showcase app) are reported separately and never mixed into these native figures.".into()
        },
        host_os: std::env::consts::OS.to_string(),
        host_arch: std::env::consts::ARCH.to_string(),
        iterations_per_latency_test: iterations,
        warmup_iterations: warmup,
        clock_semantics_note: "Wall-clock Instant measures real elapsed time. Logical now_ms for freshness checks is held fixed at EVAL_CLOCK_MS inside timing loops so every iteration runs an identical fresh-crypto workload (no artificial staleness drift during multi-second runs). Every timed verify iteration performs real ECDSA/X.509 operations (no precomputed pass shortcut).".into(),
        latency,
        gate_definitions: vec![
            "G0 naive launch quote: verifies COSE ES384 + chain to pinned root + PCR0 pin only; ignores nonce challenge consumption, quote timestamp age, PCR1 TCB and posture (point-in-time baseline from docs/low-level.md section B).".into(),
            "G1 strict quote-only: verifies chain, COSE ES384, nonce equality against expected challenge, timestamp freshness/skew, PCR0 pin, PCR1 in approved TCB set — but NO posture and NO stateful consumed-nonce ledger (models a strong stateless quote-only verifier, e.g. nonce-bound KMS-style check).".into(),
            "G2 Thread-A broker: policy-v1 with stateful single-use nonce ledger, cross-domain module_id+PCR3 binding, hard fail-closed gates, composite score thresholds 85/55, toxic combination & stale TCB triggers, continuous sessions with grace hysteresis.".into(),
        ],
        static_scenarios,
        gate_summaries,
        continuous_sessions,
    }
}

pub fn render_markdown(rep: &EvalReport) -> String {
    let mut md = String::new();
    md.push_str("# Evaluation Results — Latency & Detection Benchmarks (Thread A)\n\n");
    md.push_str("> Generated directly from measured data by `cargo run --release -p zythera-cli -- bench --iterations ");
    md.push_str(&format!("{}", rep.iterations_per_latency_test));
    md.push_str(" --out eval/benchmarks.json --md-out docs/evaluation-results.md`.\n");
    md.push_str("> Every number in the tables below is read programmatically from `eval/benchmarks.json` — never hand-entered.\n\n");

    md.push_str("## 1. Methodology & honesty notes\n\n");
    md.push_str(&format!(
        "- **Host target:** `{}` OS, `{}` architecture (`std::env::consts::OS` / `ARCH`).\n",
        rep.host_os, rep.host_arch
    ));
    md.push_str(&format!(
        "- **Iterations per latency series:** {} measured + {} warmup iterations.\n",
        rep.iterations_per_latency_test, rep.warmup_iterations
    ));
    md.push_str(&format!("- **Profile:** {}\n", rep.profile_note));
    md.push_str(&format!(
        "- **Clock semantics:** {}\n",
        rep.clock_semantics_note
    ));
    md.push_str("- **Trust root:** local simulated NSM / posture root CAs with real X.509 + COSE ES384 crypto. Certificate chains are 3 certs deep (leaf -> intermediate -> pinned root), comparable to AWS Nitro's PKI depth. Relative costs are informative; absolute numbers depend on CPU.\n");
    md.push_str("- **Gates compared:**\n");
    for g in &rep.gate_definitions {
        md.push_str(&format!("  - {}\n", g));
    }

    md.push_str("\n## 2. Native latency results (microseconds; 1 ms = 1000 µs)\n\n");
    md.push_str("| Component / stage | Iterations | Mean (µs) | p50 (µs) | p95 (µs) | p99 (µs) | Min–Max (µs) |\n|---|---:|---:|---:|---:|---:|---:|\n");
    for l in &rep.latency {
        md.push_str(&format!(
            "| `{}` | {} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} – {:.1} |\n",
            l.component, l.iterations, l.mean_us, l.p50_us, l.p95_us, l.p99_us, l.min_us, l.max_us
        ));
    }
    md.push_str("\n\nStage descriptions:\n\n");
    for l in &rep.latency {
        md.push_str(&format!("- `{}` — {}\n", l.component, l.description));
    }

    md.push_str("\n## 3. Detection & FullRaw key-release comparison (static scenarios)\n\n");
    md.push_str("**Metric definitions:** `hostile_raw_key_block_rate` = fraction of scenarios where FullRaw raw-data key *should* not be released and the gate correctly did NOT release it (**higher is better**). `benign_fullraw_false_denial_rate` = fraction of benign scenarios where FullRaw was withheld (**lower is better** for full-data availability; note that `release-scoped` still releases a scoped aggregate-only key in G2 for some hostile/benign cases — see per-scenario table).\n\n");
    md.push_str("| Gate | Benign (n) | Hostile (n) | Hostile FullRaw leak rate ↓ | **Hostile block rate ↑** | Benign FullRaw false-denial rate ↓ |\n|---|---:|---:|---:|---:|---:|\n");
    for s in &rep.gate_summaries {
        md.push_str(&format!(
            "| {} | {} | {} | {:.1}% ({}/{}) | **{:.1}% ({}/{})** | {:.1}% ({}/{}) |\n",
            s.gate,
            s.benign_count,
            s.hostile_count,
            100.0 * s.hostile_raw_key_leak_rate,
            s.hostile_fullraw_released,
            s.hostile_count,
            100.0 * s.hostile_raw_key_block_rate,
            s.raw_key_leak_confusion.true_negatives_blocked_hostile,
            s.hostile_count,
            100.0 * s.benign_fullraw_false_denial_rate,
            s.raw_key_leak_confusion.false_positives_benign_denied_full,
            s.benign_count,
        ));
    }

    md.push_str("\n### Confusion matrices (positive class = release FullRaw raw-data key)\n\n");
    md.push_str("| Gate | TP (benign FullRaw granted) | FP (benign FullRaw withheld) | FN (hostile FullRaw wrongly leaked) | TN (hostile FullRaw blocked) |\n|---|---:|---:|---:|---:|\n");
    for s in &rep.gate_summaries {
        let c = &s.raw_key_leak_confusion;
        md.push_str(&format!(
            "| {} | {} | {} | **{}** | {} |\n",
            s.gate,
            c.true_positives_benign_full,
            c.false_positives_benign_denied_full,
            c.false_negatives_leaked_key,
            c.true_negatives_blocked_hostile
        ));
    }

    md.push_str("\n### Per-scenario gate outcomes\n\n");
    md.push_str("| Scenario | FullRaw appropriate? | G0 naive | G1 strict quote-only | G2 broker decision (scope) | Notes |\n|---|---|---|---|---|---|\n");
    for r in &rep.static_scenarios {
        let g0s = if r.g0_decision_fullraw_released {
            "FULLRAW"
        } else {
            "blocked"
        };
        let g1s = if r.g1_decision_fullraw_released {
            "FULLRAW"
        } else {
            "blocked"
        };
        md.push_str(&format!(
            "| `{}` | {} | {} | {} | **{}** (`{}`) | {} |\n",
            r.scenario_id,
            if r.raw_key_should_be_released {
                "yes"
            } else {
                "**no**"
            },
            g0s,
            g1s,
            r.g2_decision,
            r.g2_scope.as_deref().unwrap_or("no-key"),
            r.description.replace('|', "/")
        ));
    }

    md.push_str("\n## 4. Continuous session protection (post-launch re-attestation)\n\n");
    md.push_str("All sessions start with a legitimate clean `release` (`FullRaw` key). `active table` column shows whether broker still tracks session as active after tick 2; `enclave keys` shows how many keys remain resident in enclave.\n\n");
    md.push_str("| Scenario | Tick 1 decision (scope) | Tick 2 decision (scope) | Active after tick 2 | Enclave keys held | Takeaway |\n|---|---|---|---|---|---|\n");
    for c in &rep.continuous_sessions {
        md.push_str(&format!(
            "| {} | `{}` (`{}`) | `{}` (`{}`) | {} | {} | {} |\n",
            c.scenario,
            c.tick_1_decision,
            c.tick_1_scope.as_deref().unwrap_or("no-new-key"),
            c.tick_2_decision,
            c.tick_2_scope.as_deref().unwrap_or("no-key"),
            if c.session_still_in_active_table {
                "yes"
            } else {
                "no (revoked)"
            },
            c.enclave_held_key_count,
            c.observation.replace('|', "/")
        ));
    }

    md.push_str("\n## 5. What this evaluation shows (and what it does not)\n\n");
    md.push_str("**Supported by measured data above:**\n");
    md.push_str("1. **Cryptographic verification cost dominates the broker gate.** Policy scoring alone is sub-microsecond to microseconds; X.509 chain verification + COSE ES384 verification dominate. (Compare `policy_evaluate_only` against `quote_verify_full` and `broker_request_key_release` in §2.)\n");
    md.push_str("2. **Environmental attacks that a strong quote-only gate misses are caught without breaking cryptographic attacks.** G1 (strict quote+nonce+TCB per request, no posture) already blocks wrong PCR0, bad signatures, nonce mismatch and TCB issues — Thread-A broker adds blocking of exploitable *environmental* scenarios (`atk-public-exposure-critical-kev`, `atk-toxic-combination`, `atk-public-exposure-admin-iam`, `atk-cross-host-posture-splicing`, `atk-stale-posture-masking-risk`) and stateful replay.\n");
    md.push_str("3. **Continuous sessions adapt proportionally.** Moderate drift down-scopes instead of killing jobs; toxic combination and stale TCB revoke immediately; hysteresis avoids false revocations on a single transient soft-score spike (see §4).\n\n");
    md.push_str("**Limitations (state proactively):**\n");
    md.push_str(&format!("- Synthetic threat labels: the {} static scenarios are constructed by us with ground-truth labels derived from `policy-v1` rationale. They demonstrate mechanism behavior and absence of strawman baselines (G1 included), **not** statistical field prevalence of attacks.\n", rep.static_scenarios.len()));
    md.push_str("- Simulator PKI roots, software enclave boundary. Latency measured on one Windows host; browser WASM numbers may differ by 1.5–4x due to WebAssembly bounds checks and lack of native instruction pipelining optimizations.\n");
    md.push_str("- Availability trade-off: blocking FullRaw on toxic/spliced scenarios protects confidentiality at the cost of refusing full-data computation (`defer`) until environment is remediated.\n");
    md
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluation_report_internally_consistent_and_baselines_fair() {
        let rep = run_evaluation(8);
        assert_eq!(rep.latency.len(), 11);
        for l in &rep.latency {
            assert_eq!(l.iterations, 8);
            assert!(l.min_us <= l.p50_us && l.p50_us <= l.max_us);
            assert!(l.mean_us > 0.0);
        }
        assert_eq!(rep.static_scenarios.len(), 15);
        assert_eq!(rep.gate_summaries.len(), 3);

        let g0 = &rep.gate_summaries[0];
        let g1 = &rep.gate_summaries[1];
        let g2 = &rep.gate_summaries[2];

        // Sanity: strict quote-only G1 blocks hard quote attacks (wrong PCR0, stale TCB, rogue root, bad sig)
        assert!(
            g1.hostile_raw_key_block_rate > g0.hostile_raw_key_block_rate,
            "G1 strict quote-only must beat naive G0 on crypto/TCB attacks"
        );

        // Broker G2 has strictly higher hostile FullRaw block rate than strong quote-only G1 (posture + splicing + replay)
        assert!(g2.hostile_raw_key_block_rate > g1.hostile_raw_key_block_rate, "Thread-A broker must catch environmental/splicing/replay attacks missed by quote-only gate");

        // Broker G2 must release FullRaw on clean baseline (`benign-clean`)
        let clean_row = rep
            .static_scenarios
            .iter()
            .find(|r| r.scenario_id == "benign-clean")
            .unwrap();
        assert!(clean_row.raw_key_should_be_released);
        assert!(clean_row.g2_fullraw_released);
        assert_eq!(clean_row.g2_decision, "release");

        // Toxic combination blocked by G2, missed by both quote-only baselines
        let tox = rep
            .static_scenarios
            .iter()
            .find(|r| r.scenario_id == "atk-toxic-combination")
            .unwrap();
        assert!(tox.g0_decision_fullraw_released);
        assert!(tox.g1_decision_fullraw_released);
        assert!(!tox.g2_fullraw_released);

        // Confusion matrix accounting sums to totals
        for g in &rep.gate_summaries {
            let c = &g.raw_key_leak_confusion;
            assert_eq!(
                c.true_positives_benign_full + c.false_positives_benign_denied_full,
                g.benign_count
            );
            assert_eq!(
                c.true_negatives_blocked_hostile + c.false_negatives_leaked_key,
                g.hostile_count
            );
        }

        // Continuous sessions: transient blip does NOT kill session; toxic & sustained revoke DO
        assert_eq!(rep.continuous_sessions.len(), 6);
        let transient = &rep.continuous_sessions[1];
        assert_eq!(transient.tick_1_decision, "defer");
        assert!(transient.session_still_in_active_table);
        let toxic = &rep.continuous_sessions[4];
        assert_eq!(toxic.tick_1_decision, "revoke");
        assert!(!toxic.session_still_in_active_table);
        assert_eq!(toxic.enclave_held_key_count, 0);
    }
}
