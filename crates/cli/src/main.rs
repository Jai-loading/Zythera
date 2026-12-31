use attest::bundle::verify_bundle_from_json;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zythera_cli::fixtures::{generate_fixtures, policy_from_file};
use zythera_cli::scenarios::{run_scenario, SCENARIO_NAMES};

const USAGE: &str = r#"zythera-cli — Zythera verification and simulation CLI (C5)

USAGE:
  zythera-cli verify-bundle --bundle <path.json> --policy <policy.json> [--at-now <ms>] [--json]
  zythera-cli fixtures --out <dir>
  zythera-cli scenario --name <scenario> [--json]
  zythera-cli bench [--iterations <N>] [--out <json>] [--md-out <md>]
  zythera-cli help

NOTES:
  * All simulator quotes use a local prototype NSM root, never AWS hardware roots.
  * verify-bundle exit codes: 0 = VALID offline, 1 = verification FAILED, 2 = usage/IO error.

EXAMPLES:
  cargo run -p zythera-cli -- verify-bundle --bundle fixtures/bundles/valid-full-raw.bundle.json --policy fixtures/policies/quote-policy.json
  cargo run -p zythera-cli -- verify-bundle --bundle fixtures/bundles/invalid-tampered-scope.bundle.json --policy fixtures/policies/quote-policy.json
  cargo run -p zythera-cli -- scenario --name downscope-session
  zythera-cli scenario --name downscope-session

AVAILABLE SCENARIOS:
"#;

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" || args[0] == "help" {
        println!("{USAGE}{}", SCENARIO_NAMES.join(", "));
        return ExitCode::SUCCESS;
    }

    match args[0].as_str() {
        "verify-bundle" => cmd_verify(&args[1..]),
        "fixtures" => cmd_fixtures(&args[1..]),
        "scenario" => cmd_scenario(&args[1..]),
        "bench" => cmd_bench(&args[1..]),
        other => {
            eprintln!(
                "Unknown subcommand '{other}'.\n\n{USAGE}{}",
                SCENARIO_NAMES.join(", ")
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_verify(args: &[String]) -> ExitCode {
    let (Some(bundle_path), Some(policy_path)) =
        (flag_value(args, "--bundle"), flag_value(args, "--policy"))
    else {
        eprintln!("verify-bundle requires --bundle <path> and --policy <path>\n\n{USAGE}");
        return ExitCode::from(2);
    };
    let policy = match policy_from_file(Path::new(&policy_path)) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Error loading policy: {e}");
            return ExitCode::from(2);
        }
    };
    let bundle_json = match std::fs::read_to_string(&bundle_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error reading bundle file {bundle_path}: {e}");
            return ExitCode::from(2);
        }
    };
    let at_now = flag_value(args, "--at-now").and_then(|s| s.parse::<u64>().ok());
    let report = verify_bundle_from_json(&bundle_json, &policy, at_now);

    if args.iter().any(|a| a == "--json") {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        println!("======================================================================");
        println!("OFFLINE BUNDLE VERIFICATION (third-party verifier, zero compute-host contact)");
        println!("======================================================================");
        println!("Bundle   : {bundle_path}");
        println!(
            "Verdict  : {}",
            if report.valid {
                "VALID [PASS]"
            } else {
                "INVALID [FAIL]"
            }
        );
        println!("Summary  : {}", report.summary);
        println!(
            "Metadata : scope={}, trust_mode={}",
            report.scope.as_deref().unwrap_or("-"),
            report.trust_mode.as_deref().unwrap_or("-")
        );
        println!("Trust root: simulated-dev-root (local prototype Root CA — NOT AWS hardware)");
        println!("----------------------------------------------------------------------");
        for c in &report.checks {
            let tag = if c.passed { "PASS" } else { "FAIL" };
            println!("[{tag}] {} — {}", c.label, c.detail);
        }
        println!("======================================================================");
    }

    if report.valid {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_fixtures(args: &[String]) -> ExitCode {
    let out = flag_value(args, "--out").unwrap_or_else(|| "fixtures".to_string());
    let out_path: PathBuf = PathBuf::from(out);
    match generate_fixtures(&out_path) {
        Ok(m) => {
            println!(
                "Generated {} sample bundles in {} plus policies, root certs, COSE binaries.",
                m.entries.len(),
                out_path.display()
            );
            println!("Trust anchor: {}", m.trust_anchor_note);
            for e in m.entries {
                println!(
                    "  [{}] {} — {}",
                    if e.expected_valid { "PASS" } else { "FAIL" },
                    e.file,
                    e.label
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("Fixture generation failed: {e}");
            ExitCode::from(2)
        }
    }
}

fn cmd_scenario(args: &[String]) -> ExitCode {
    let Some(name) = flag_value(args, "--name") else {
        eprintln!(
            "scenario requires --name <name>\nAvailable: {}",
            SCENARIO_NAMES.join(", ")
        );
        return ExitCode::from(2);
    };
    match run_scenario(&name) {
        Ok(rep) => {
            if args.iter().any(|a| a == "--json") {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            } else {
                println!(
                    "Scenario: {} (threat model: {})",
                    rep.name, rep.threat_model
                );
                println!("--------------------------------------------------------------");
                for (i, s) in rep.steps.iter().enumerate() {
                    println!(
                        "Step {}: {} -> decision={} | scope={} | score={} | key_released={} | mode={}",
                        i + 1,
                        s.label,
                        s.decision,
                        s.scope.as_deref().unwrap_or("-"),
                        s.trust_score.map(|v| v.to_string()).unwrap_or_else(|| "n/a".into()),
                        s.key_released,
                        s.trust_mode
                    );
                    for r in &s.reasons {
                        println!("    * {r}");
                    }
                }
                if !rep.observations.is_empty() {
                    println!("--------------------------------------------------------------");
                    for o in &rep.observations {
                        println!("  Observation: {o}");
                    }
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("Error running scenario: {e}");
            ExitCode::from(2)
        }
    }
}

fn cmd_bench(args: &[String]) -> ExitCode {
    let iterations: usize = flag_value(args, "--iterations")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(200);
    if cfg!(debug_assertions) {
        eprintln!("WARNING: running DEBUG build. Latency numbers are unoptimized and not publication-grade. Re-run with `cargo run --release -p zythera-cli -- bench ...`.");
    }
    let out_json = flag_value(args, "--out").unwrap_or_else(|| "eval/benchmarks.json".to_string());
    let out_md =
        flag_value(args, "--md-out").unwrap_or_else(|| "docs/evaluation-results.md".to_string());

    println!("Running evaluation harness (iterations={iterations}) ...");
    let rep = zythera_cli::eval::run_evaluation(iterations);
    if let Some(parent) = std::path::Path::new(&out_json).parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            eprintln!("cannot create {}: {e}", parent.display());
            return ExitCode::from(2);
        }
    }
    if let Err(e) = std::fs::write(
        &out_json,
        format!("{}\n", serde_json::to_string_pretty(&rep).unwrap()),
    ) {
        eprintln!("cannot write {out_json}: {e}");
        return ExitCode::from(2);
    }
    if let Some(parent) = std::path::Path::new(&out_md).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Err(e) = std::fs::write(&out_md, zythera_cli::eval::render_markdown(&rep)) {
        eprintln!("cannot write {out_md}: {e}");
        return ExitCode::from(2);
    }

    println!("Wrote {out_json} and {out_md}");
    for l in &rep.latency {
        println!(
            "  {:<45} mean={:>8.1} us  p50={:>8.1} us  p95={:>8.1} us  p99={:>8.1} us",
            l.component, l.mean_us, l.p50_us, l.p95_us, l.p99_us
        );
    }
    for g in &rep.gate_summaries {
        println!("  Gate [{}]: hostile FullRaw block={:.1}% (leak {} / {}), benign FullRaw false-denial={:.1}%",
            g.gate, 100.0 * g.hostile_raw_key_block_rate, g.hostile_fullraw_released, g.hostile_count, 100.0 * g.benign_fullraw_false_denial_rate);
    }
    ExitCode::SUCCESS
}
