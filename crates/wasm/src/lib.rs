//! # zythera-wasm — wasm-bindgen bridge to the Thread-A Trust Lab
//!
//! Exposes `WasmTrustLab` to TypeScript. Complex payloads cross the boundary as JSON strings
//! (inspectable in DevTools, zero serde-wasm-bindgen surprises). All heavy logic lives in `LabWorld`,
//! which is unit-tested natively without a browser.

pub mod bench;
pub mod graph;
pub mod samples;
pub mod types;
pub mod world;

use wasm_bindgen::prelude::*;
use world::LabWorld;

#[wasm_bindgen]
pub struct WasmTrustLab {
    world: LabWorld,
}

#[wasm_bindgen]
impl WasmTrustLab {
    #[wasm_bindgen(constructor)]
    pub fn new() -> WasmTrustLab {
        WasmTrustLab {
            world: LabWorld::new(),
        }
    }

    pub fn reset(&mut self) -> String {
        self.world = LabWorld::new();
        self.to_json(&self.world.snapshot())
    }

    pub fn snapshot(&self) -> String {
        self.to_json(&self.world.snapshot())
    }

    pub fn set_threat_model(&mut self, mode: &str) -> String {
        match self.world.set_threat_model(mode) {
            Ok(s) => self.to_json(&s),
            Err(e) => self.error_json(&e),
        }
    }

    pub fn apply_preset(&mut self, preset: &str) -> String {
        match self.world.apply_preset(preset) {
            Ok(s) => self.to_json(&s),
            Err(e) => self.error_json(&e),
        }
    }

    pub fn set_custom_posture(&mut self, json: &str) -> String {
        match self.world.set_custom_posture(json) {
            Ok(s) => self.to_json(&s),
            Err(e) => self.error_json(&e),
        }
    }

    pub fn request_key(&mut self, mutation: Option<String>) -> String {
        {
            let r = self.world.request_key(mutation);
            self.result_or_error(r)
        }
    }

    pub fn replay_last(&mut self) -> String {
        {
            let r = self.world.replay_last();
            self.result_or_error(r)
        }
    }

    pub fn reattest(&mut self, session_id: Option<String>) -> String {
        {
            let r = self.world.reattest(session_id);
            self.result_or_error(r)
        }
    }

    pub fn tick_all_sessions(&mut self, advance_ms: f64, run_reattest: bool) -> String {
        let ms = advance_ms.max(0.0) as u64;
        let r = self.world.tick_all_sessions(ms, run_reattest);
        self.to_json(&r)
    }

    pub fn set_focus_session(&mut self, session_id: &str) -> String {
        {
            let r = self.world.set_focus_session(session_id);
            self.to_json(&r)
        }
    }

    pub fn compute(&mut self, op: &str, session_id: Option<String>) -> String {
        {
            let r = self.world.compute(op, session_id);
            self.to_json(&r)
        }
    }

    pub fn get_bundle_by_log(&self, log_id: &str) -> Option<String> {
        self.world.get_bundle_by_log(log_id)
    }

    pub fn verify_bundle(
        &self,
        bundle_json: &str,
        policy_override_json: Option<String>,
        at_current_clock: bool,
    ) -> String {
        self.world
            .verify_bundle_json(bundle_json, policy_override_json, at_current_clock)
    }

    pub fn sample_bundles(&self) -> String {
        self.to_json(&samples::build_sample_bundles())
    }

    pub fn run_wasm_benchmarks(&self) -> String {
        self.world.run_wasm_benchmarks()
    }
}

impl WasmTrustLab {
    fn to_json<T: serde::Serialize>(&self, v: &T) -> String {
        serde_json::to_string(v)
            .unwrap_or_else(|e| format!("{{\"error\":\"serialization failed: {}\"}}", e))
    }

    fn error_json(&self, msg: &str) -> String {
        let v = serde_json::json!({ "ok": false, "error": msg, "snapshot": self.world.snapshot() });
        self.to_json(&v)
    }

    fn result_or_error(&mut self, r: Result<types::ActionResult, String>) -> String {
        match r {
            Ok(a) => self.to_json(&a),
            Err(e) => self.error_json(&e),
        }
    }
}

impl Default for WasmTrustLab {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::{ActionResult, ComputeAttemptResult, SampleBundleItem, Snapshot};

    fn parse<T: serde::de::DeserializeOwned>(s: impl AsRef<str>) -> T {
        let s = s.as_ref();
        serde_json::from_str(s)
            .unwrap_or_else(|e| panic!("JSON parse failed: {e}\nbody: {}", &s[..s.len().min(300)]))
    }

    #[test]
    fn wasm_bridge_full_lifecycle_via_json_boundary() {
        let mut lab = WasmTrustLab::new();
        let s0: Snapshot = parse(lab.snapshot());
        assert_eq!(s0.active_sessions.len(), 0);
        assert_eq!(s0.decision_counts["release"], 0);

        // Clean preset + request -> release FullRaw
        lab.apply_preset("clean");
        let r: ActionResult = parse(lab.request_key(None));
        assert!(r.ok);
        let resp = r.response.unwrap();
        assert_eq!(resp.decision.as_str(), "release");
        assert_eq!(resp.scope.unwrap().as_str(), "FullRaw");
        assert!(resp.wrapped_key.is_some());
        let sid = resp.session_id.clone().unwrap();

        // Compute raw rows -> bundle valid offline
        let c: ComputeAttemptResult = parse(lab.compute("full", None));
        assert!(c.ok, "{}", c.message);
        assert_eq!(c.bundle_valid_offline, Some(true));
        let bundle_json = serde_json::to_string(&c.bundle.unwrap()).unwrap();
        let v: attest::bundle::BundleVerificationReport =
            parse(lab.verify_bundle(&bundle_json, None, false));
        assert!(v.valid);

        // Replay last exchange -> refused by nonce ledger
        let replay: ActionResult = parse(lab.replay_last());
        assert!(replay.ok);
        assert_eq!(
            replay.response.as_ref().unwrap().decision.as_str(),
            "refuse"
        );
        assert!(replay.response.as_ref().unwrap().wrapped_key.is_none());

        // Public IP posture -> new request release-scoped; raw compute ScopeViolation, aggregate OK
        lab.apply_preset("public-ip");
        let r2: ActionResult = parse(lab.request_key(None));
        assert_eq!(
            r2.response.as_ref().unwrap().decision.as_str(),
            "release-scoped"
        );
        let raw_c: ComputeAttemptResult = parse(lab.compute("full", None));
        assert!(!raw_c.ok);
        assert_eq!(raw_c.error_kind.as_deref(), Some("ScopeViolation"));
        let agg_c: ComputeAttemptResult = parse(lab.compute("agg", Some(sid.clone())));
        // Old full key for sid1 still held (new session got scoped key); request agg on NEW scoped session:
        let sid2 = r2.response.as_ref().unwrap().session_id.clone().unwrap();
        let agg_c2: ComputeAttemptResult = parse(lab.compute("agg", Some(sid2.clone())));
        assert!(agg_c2.ok);
        let _ = agg_c;

        // Re-attest focus session under toxic combo -> revoke & key purged
        lab.apply_preset("toxic-combo");
        let rev: ActionResult = parse(lab.reattest(Some(sid2.clone())));
        assert_eq!(rev.response.unwrap().decision.as_str(), "revoke");
        assert_eq!(rev.ingest_outcome.unwrap().action, "cleared_revoked_key");

        // Quote mutations each hit their intended check
        for (preset, mut_tag, check_id) in [
            ("expired-leaf", "expired-leaf", "cert_validity_leaf"),
            ("future-leaf", "future-leaf", "cert_validity_leaf"),
            ("tamper-cose", "tamper-cose", "cose_es384_signature"),
            ("swap-pubkey", "swap-pubkey", "cose_es384_signature"),
            ("bad-nonce", "bad-nonce", "nonce_match"),
        ] {
            lab.apply_preset(preset);
            let rr: ActionResult = parse(lab.request_key(Some(mut_tag.to_string())));
            let qrep = rr.response.unwrap().quote_report;
            assert!(!qrep.hard_gates_ok, "{preset} should fail hard quote gate");
            assert!(
                qrep.checks.iter().any(|c| c.id == check_id && !c.passed),
                "{preset}: expected failing check {check_id}, got {:?}",
                qrep.checks
            );
        }

        // Rogue root chain fails even though COSE signature valid under rogue chain
        lab.apply_preset("rogue-root");
        let rr: ActionResult = parse(lab.request_key(Some("rogue-root".to_string())));
        assert!(
            rr.response.unwrap().quote_report.failure_class
                == Some(attest::verify::QuoteFailureClass::Unverifiable)
        );

        // Stale posture -> defer (no key)
        lab.apply_preset("stale-posture");
        let st: ActionResult = parse(lab.request_key(None));
        assert_eq!(st.response.unwrap().decision.as_str(), "defer");

        // Splice posture -> refuse binding
        lab.apply_preset("splice-posture");
        let sp: ActionResult = parse(lab.request_key(None));
        let spr = sp.response.unwrap();
        assert_eq!(spr.decision.as_str(), "refuse");
        assert!(spr
            .reason_codes
            .contains(&"environment_binding_mismatch".to_string()));

        // Malicious provider fallback
        let _: Snapshot = parse(lab.set_threat_model("fully_malicious_provider"));
        lab.apply_preset("toxic-combo");
        let r2t: ActionResult = parse(lab.request_key(None));
        assert_eq!(r2t.response.unwrap().trust_mode, "quote-only-fallback");

        // Sample bundles match expectations when verified via bridge
        let samples: Vec<SampleBundleItem> = parse(lab.sample_bundles());
        assert_eq!(samples.len(), 7);
        for s in &samples {
            let bj = serde_json::to_string(&s.bundle).unwrap();
            let vr: attest::bundle::BundleVerificationReport =
                parse(lab.verify_bundle(&bj, None, false));
            assert_eq!(
                vr.valid, s.expected_valid,
                "sample '{}' mismatch: {}",
                s.label, vr.summary
            );
        }

        // Tick all sessions returns valid summaries
        let t = lab.tick_all_sessions(15_000.0, true);
        assert!(!t.is_empty());
        assert!(lab.get_bundle_by_log("missing-id").is_none());
    }

    #[test]
    fn custom_posture_sliders_and_security_graph_and_bench_work() {
        let mut world = LabWorld::new();
        let s = world.set_custom_posture(r#"{"network_exposure":"public","iam_privilege":"admin","critical_kev_count":1,"port_22":true}"#).unwrap();
        assert!(s.posture_preview.score_breakdown.toxic_combination);
        assert_eq!(s.posture_preview.score_breakdown.score, 0);
        assert!(s
            .graph
            .attack_paths
            .iter()
            .any(|p| p.id == "ap-toxic" && p.active));

        let s2 = world.set_custom_posture(r#"{"network_exposure":"private","iam_privilege":"least_priv","critical_kev_count":0,"medium_cve_count":1,"port_22":false}"#).unwrap();
        assert_eq!(s2.posture_preview.score_breakdown.score, 100 - 4); // private + 1 non-KEV CVSS 5.3 (4 pts) -> 96
        assert!(s2.graph.attack_paths.iter().all(|p| !p.active));

        let bench = world.run_wasm_benchmarks();
        let v: serde_json::Value = serde_json::from_str(&bench).unwrap();
        assert_eq!(v["series"].as_array().unwrap().len(), 5);
    }
}
