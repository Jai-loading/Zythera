use std::process::Command;
use zythera_cli::fixtures::{generate_fixtures, FixtureManifest};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_zythera-cli")
}

#[test]
fn generated_fixtures_match_manifest_expectations_via_cli_exit_codes() {
    let dir = std::env::temp_dir().join(format!("pc-fixtures-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let manifest: FixtureManifest = generate_fixtures(&dir).expect("generate fixtures");

    for entry in &manifest.entries {
        let bundle_path = dir.join(&entry.file);
        let policy_path = dir.join(&manifest.policy_file);
        let out = Command::new(bin())
            .arg("verify-bundle")
            .arg("--bundle")
            .arg(&bundle_path)
            .arg("--policy")
            .arg(&policy_path)
            .output()
            .expect("run zythera-cli");
        let code = out.status.code().unwrap_or(-1);
        if entry.expected_valid {
            assert_eq!(
                code,
                0,
                "expected PASS for {}: {}\n{}",
                entry.file,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(String::from_utf8_lossy(&out.stdout).contains("VALID [PASS]"));
        } else {
            assert_eq!(
                code,
                1,
                "expected FAIL for {}: {}",
                entry.file,
                String::from_utf8_lossy(&out.stdout)
            );
            assert!(String::from_utf8_lossy(&out.stdout).contains("INVALID [FAIL]"));
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scenarios_and_help_run_cleanly() {
    let help = Command::new(bin()).arg("help").output().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("zythera-cli"));

    for s in zythera_cli::scenarios::SCENARIO_NAMES {
        let out = Command::new(bin())
            .arg("scenario")
            .arg("--name")
            .arg(s)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "scenario {} failed: {}",
            s,
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("decision="));
    }

    // Usage error returns exit code 2
    let bad = Command::new(bin())
        .arg("scenario")
        .arg("--name")
        .arg("nonexistent-scenario")
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn committed_fixtures_directory_is_in_sync() {
    // CARGO_MANIFEST_DIR = crates/cli -> repo root is ../..
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let fixtures = root.join("fixtures");
    if !fixtures.exists() {
        panic!(
            "committed fixtures/ directory missing at {}",
            fixtures.display()
        );
    }
    let manifest: FixtureManifest =
        serde_json::from_str(&std::fs::read_to_string(fixtures.join("manifest.json")).unwrap())
            .unwrap();
    for entry in &manifest.entries {
        let out = Command::new(bin())
            .arg("verify-bundle")
            .arg("--bundle")
            .arg(fixtures.join(&entry.file))
            .arg("--policy")
            .arg(fixtures.join(&manifest.policy_file))
            .arg("--json")
            .output()
            .unwrap();
        let code = out.status.code().unwrap_or(-1);
        assert_eq!(
            code,
            if entry.expected_valid { 0 } else { 1 },
            "committed fixture {} mismatched manifest: {}",
            entry.file,
            String::from_utf8_lossy(&out.stdout)
        );
    }
}
