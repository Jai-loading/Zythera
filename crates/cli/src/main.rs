use attest::bundle::verify_bundle_from_json;
use pc_cli::fixtures::{generate_fixtures, policy_from_file};
use pc_cli::scenarios::{run_scenario, SCENARIO_NAMES};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = r#"pc-cli — private_compute verification and simulation CLI (C5)

USAGE:
  pc-cli verify-bundle --bundle <path.json> --policy <policy.json> [--at-now <ms>] [--json]
  pc-cli fixtures --out <dir>
  pc-cli scenario --name <scenario> [--json]
  pc-cli help

NOTES:
  * All simulator quotes use a local prototype NSM root, never AWS hardware roots.
  * verify-bundle exit codes: 0 = VALID offline, 1 = verification FAILED, 2 = usage/IO error.

EXAMPLES:
  cargo run -p pc-cli -- verify-bundle --bundle fixtures/bundles/valid-full-raw.bundle.json --policy fixtures/policies/quote-policy.json
  cargo run -p pc-cli -- verify-bundle --bundle fixtures/bundles/invalid-tampered-scope.bundle.json --policy fixtures/policies/quote-policy.json
  cargo run -p pc-cli -- scenario --name downscope-session
  pc-cli scenario --name downscope-session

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
