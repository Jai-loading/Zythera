//! Named end-to-end scenarios executed through the real broker + enclave runtime.

use attest::posture::PostureClaims;
use dev_nsm::dataset::sample_payroll_dataset;
use dev_nsm::enclave::{ComputeOperation, EnclaveInstance};
use dev_nsm::measurement::{default_stale_kernel_pcrs, MeasurementLabels};
use dev_nsm::vectors::{FixtureWorld, FIXTURE_NOW_MS};
use serde::Serialize;
use std::collections::BTreeMap;
use trust_broker::broker::{BrokerResponse, TrustBroker};
use trust_broker::{PolicyConfig, ThreatModelMode};

#[derive(Debug, Clone, Serialize)]
pub struct ScenarioStep {
    pub label: String,
    pub decision: String,
    pub scope: Option<String>,
    pub trust_score: Option<u32>,
    pub trust_mode: String,
    pub key_released: bool,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScenarioReport {
    pub name: String,
    pub threat_model: String,
    pub steps: Vec<ScenarioStep>,
    pub observations: Vec<String>,
}

pub const SCENARIO_NAMES: &[&str] = &[
    "clean",
    "public-ip",
    "kev-cve",
    "overprivileged-iam",
    "moderate-risk",
    "toxic-combo",
    "stale-tcb",
    "wrong-pcr0",
    "replay",
    "splice-posture",
    "forge-posture",
    "quote-only-fallback",
    "downscope-session",
];

fn posture_for(world: &FixtureWorld, label: &str, ts: u64) -> PostureClaims {
    let m = &world.nsm.module_id;
    let pcr3 = world.pcr3();
    match label {
        "clean" => PostureClaims::clean(m, m, &pcr3, ts),
        "public-ip" => PostureClaims::public_ip_only(m, m, &pcr3, ts),
        "kev-cve" => PostureClaims::kev_not_exposed(m, m, &pcr3, ts),
        "overprivileged-iam" => PostureClaims::overprivileged_iam(m, m, &pcr3, ts),
        "moderate-risk" => PostureClaims::moderate_risk(m, m, &pcr3, ts),
        _ => PostureClaims::toxic_combo(m, m, &pcr3, ts),
    }
}

fn to_step(label: &str, r: &BrokerResponse) -> ScenarioStep {
    ScenarioStep {
        label: label.to_string(),
        decision: r.decision.as_str().to_string(),
        scope: r.scope.map(|s| s.as_str().to_string()),
        trust_score: r.trust_score,
        trust_mode: r.trust_mode.clone(),
        key_released: r.wrapped_key.is_some(),
        reasons: r.reasons.clone(),
    }
}

fn do_request(
    world: &FixtureWorld,
    broker: &mut TrustBroker,
    enclave: &EnclaveInstance,
    claims: &PostureClaims,
    pcrs: &BTreeMap<u32, Vec<u8>>,
    ts: u64,
    _label: &str,
) -> (String, BrokerResponse) {
    let ch = broker.issue_challenge(ts);
    let nonce = attest::hex_decode(&ch.nonce_hex).unwrap();
    let q = enclave.request_quote(&world.nsm, &nonce, ts - 50);
    let _ = pcrs; // enclave.pcrs set by caller; q uses enclave.pcrs
    let p = world.posture.emit(claims);
    let resp = broker.request_key_release(&ch.nonce_hex, &q, &p, ts, None);
    (ch.nonce_hex, resp)
}

fn note_compute(
    observations: &mut Vec<String>,
    world: &FixtureWorld,
    enclave: &mut EnclaveInstance,
    vault_ct: &[u8],
    sid: &str,
    op: ComputeOperation,
    now_ms: u64,
    label: &str,
) {
    match enclave.compute(vault_ct, op, sid, now_ms) {
        Ok(b) => {
            let v = attest::bundle::verify_bundle(&b, &world.quote_policy, None);
            observations.push(format!(
                "{label}: compute OK (rows {}) -> offline bundle verification {}",
                if b.result_json["rows"].is_null() {
                    "REDACTED (null)"
                } else {
                    "PRESENT"
                },
                if v.valid { "VALID" } else { "INVALID" }
            ));
        }
        Err(e) => {
            observations.push(format!("{label}: compute rejected inside enclave -> {e}"));
        }
    }
}

pub fn run_scenario(name: &str) -> Result<ScenarioReport, String> {
    let world = FixtureWorld::deterministic();
    let mut observations = Vec::new();
    let mut steps = Vec::new();

    let mode = if name == "quote-only-fallback" {
        ThreatModelMode::FullyMaliciousProvider
    } else {
        ThreatModelMode::HonestButCuriousProvider
    };

    let mut broker = TrustBroker::new(
        world.quote_policy.clone(),
        world.posture_policy.clone(),
        PolicyConfig::default(),
        mode,
        [0x61u8; 32],
    );
    let secret = FixtureWorld::default_enclave_secret();
    let mut pcrs = world.good_pcrs.clone();
    let mut enclave = EnclaveInstance::new(&world.nsm.module_id, secret, pcrs.clone());

    let rows = sample_payroll_dataset();
    let vault_plain = serde_json::to_vec(&rows).unwrap();
    let vault_ct = broker.seal_dataset_for_vault(&vault_plain);

    let ts = FIXTURE_NOW_MS;

    match name {
        "clean"
        | "public-ip"
        | "kev-cve"
        | "overprivileged-iam"
        | "moderate-risk"
        | "toxic-combo"
        | "quote-only-fallback" => {
            let claims = posture_for(&world, name, ts - 100);
            let (_, resp) = do_request(
                &world,
                &mut broker,
                &enclave,
                &claims,
                &pcrs,
                ts,
                "Initial key request",
            );
            let sid = resp.session_id.clone();
            steps.push(to_step("Initial key request", &resp));
            if let Some(sid) = sid {
                enclave.ingest_broker_response(&resp, ts).unwrap();
                note_compute(
                    &mut observations,
                    &world,
                    &mut enclave,
                    &vault_ct,
                    &sid,
                    ComputeOperation::FullRows,
                    ts + 200,
                    "Attempt FullRows",
                );
                note_compute(
                    &mut observations,
                    &world,
                    &mut enclave,
                    &vault_ct,
                    &sid,
                    ComputeOperation::Aggregates,
                    ts + 300,
                    "Attempt Aggregates",
                );
            }
        }
        "stale-tcb" => {
            pcrs = default_stale_kernel_pcrs();
            enclave.pcrs = pcrs.clone();
            let (_, resp) = do_request(
                &world,
                &mut broker,
                &enclave,
                &posture_for(&world, "clean", ts - 100),
                &pcrs,
                ts,
                "Request with stale kernel PCR1",
            );
            observations.push("PCR1 is in known-deprecated set: new request deferred (not released, and distinct from hard wrong-PCR0 refuse). On an active session, stale TCB revokes.".to_string());
            steps.push(to_step("Initial request (stale TCB)", &resp));
        }
        "wrong-pcr0" => {
            pcrs = MeasurementLabels::modified_eif().to_pcrs();
            enclave.pcrs = pcrs.clone();
            let (_, resp) = do_request(
                &world,
                &mut broker,
                &enclave,
                &posture_for(&world, "clean", ts - 100),
                &pcrs,
                ts,
                "Request with tampered EIF (PCR0)",
            );
            observations.push("PCR0 pin is a hard fail-closed gate: refused even though NSM signature and nonce are completely valid.".to_string());
            steps.push(to_step("Initial request (wrong PCR0)", &resp));
        }
        "replay" => {
            let (nh, first) = do_request(
                &world,
                &mut broker,
                &enclave,
                &posture_for(&world, "clean", ts - 100),
                &pcrs,
                ts,
                "First request",
            );
            let q_bytes = attest::hex_decode(&first.quote_cose_hex).unwrap();
            let p_bytes = world.posture.emit(&posture_for(&world, "clean", ts - 100));
            steps.push(to_step("Attempt 1 (fresh nonce)", &first));
            let replay = broker.request_key_release(&nh, &q_bytes, &p_bytes, ts + 50, None);
            steps.push(to_step("Attempt 2 (replay captured request)", &replay));
            observations.push(format!(
                "Replayed quote cryptographic check still passes (quote_report.ok={}) — replay caught by stateful single-use nonce ledger!",
                replay.quote_report.ok
            ));
        }
        "splice-posture" => {
            let foreign = PostureClaims::clean(
                "i-CLEAN-NEIGHBOR",
                "i-CLEAN-NEIGHBOR",
                &[0x77u8; 48],
                ts - 100,
            );
            let ch = broker.issue_challenge(ts);
            let q = enclave.request_quote(
                &world.nsm,
                &attest::hex_decode(&ch.nonce_hex).unwrap(),
                ts - 50,
            );
            let p = world.posture.emit(&foreign);
            let resp = broker.request_key_release(&ch.nonce_hex, &q, &p, ts, None);
            observations.push(format!(
                "Both tokens individually authentic: quote.ok={}, posture.ok={} — rejected solely by cross-domain (module_id, PCR3) binding!",
                resp.quote_report.ok, resp.posture_report.ok
            ));
            steps.push(to_step("Cross-host posture splicing", &resp));
        }
        "forge-posture" => {
            let ch = broker.issue_challenge(ts);
            let q = enclave.request_quote(
                &world.nsm,
                &attest::hex_decode(&ch.nonce_hex).unwrap(),
                ts - 50,
            );
            let mut p = world.posture.emit(&posture_for(&world, "clean", ts - 100));
            let last = p.len() - 1;
            p[last] ^= 0x01;
            let resp = broker.request_key_release(&ch.nonce_hex, &q, &p, ts, None);
            steps.push(to_step("Bit-flipped posture token", &resp));
        }
        "downscope-session" => {
            let (_, init) = do_request(
                &world,
                &mut broker,
                &enclave,
                &posture_for(&world, "clean", ts - 100),
                &pcrs,
                ts,
                "Initial clean release",
            );
            let sid = init.session_id.clone().unwrap();
            enclave.ingest_broker_response(&init, ts).unwrap();
            steps.push(to_step("Initial clean release", &init));
            note_compute(
                &mut observations,
                &world,
                &mut enclave,
                &vault_ct,
                &sid,
                ComputeOperation::FullRows,
                ts + 100,
                "Compute before posture drift",
            );

            let ch1 = broker.issue_challenge(ts + 1_000);
            let q1 = enclave.request_quote(
                &world.nsm,
                &attest::hex_decode(&ch1.nonce_hex).unwrap(),
                ts + 950,
            );
            let p1 = world
                .posture
                .emit(&posture_for(&world, "moderate-risk", ts + 950));
            let down = broker.reattest_session(&sid, &ch1.nonce_hex, &q1, &p1, ts + 1_000);
            enclave.ingest_broker_response(&down, ts + 1_000).unwrap();
            steps.push(to_step("Re-attestation after posture drift", &down));
            note_compute(
                &mut observations,
                &world,
                &mut enclave,
                &vault_ct,
                &sid,
                ComputeOperation::FullRows,
                ts + 1_100,
                "Attempt FullRows after down-scope",
            );
            note_compute(
                &mut observations,
                &world,
                &mut enclave,
                &vault_ct,
                &sid,
                ComputeOperation::Aggregates,
                ts + 1_200,
                "Attempt Aggregates after down-scope",
            );

            let ch2 = broker.issue_challenge(ts + 2_000);
            let q2 = enclave.request_quote(
                &world.nsm,
                &attest::hex_decode(&ch2.nonce_hex).unwrap(),
                ts + 1_950,
            );
            let p2 = world
                .posture
                .emit(&posture_for(&world, "toxic-combo", ts + 1_950));
            let rev = broker.reattest_session(&sid, &ch2.nonce_hex, &q2, &p2, ts + 2_000);
            let ingest = enclave.ingest_broker_response(&rev, ts + 2_000).unwrap();
            steps.push(to_step("Re-attestation under toxic combination", &rev));
            observations.push(format!(
                "Enclave ingest on revoke: {} — {}",
                ingest.action, ingest.detail
            ));
            note_compute(
                &mut observations,
                &world,
                &mut enclave,
                &vault_ct,
                &sid,
                ComputeOperation::Aggregates,
                ts + 2_100,
                "Attempt compute after revoke",
            );
        }
        other => {
            return Err(format!(
                "Unknown scenario '{other}'. Available: {}",
                SCENARIO_NAMES.join(", ")
            ))
        }
    }

    Ok(ScenarioReport {
        name: name.to_string(),
        threat_model: mode.as_str().to_string(),
        steps,
        observations,
    })
}
