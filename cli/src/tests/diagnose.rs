use assert_cmd::{Command, cargo_bin};
use assert_fs::TempDir;
#[cfg(feature = "rules-profiling")]
use assert_fs::fixture::ChildPath;
use assert_fs::prelude::*;
use predicates::prelude::*;
use serde_json;

#[test]
fn diagnose_reports_slow_pattern() {
    let temp_dir = TempDir::new().unwrap();
    let input_file = temp_dir.child("rules.yar");
    input_file
        .write_str(
            r#"rule slow_rule { strings: $a = /[A-Za-z]{2,}/ condition: $a }"#,
        )
        .unwrap();

    Command::new(cargo_bin!("yr"))
        .arg("diagnose")
        .arg(input_file.path())
        .assert()
        .stdout(predicate::str::contains("slow_rule"))
        .stdout(predicate::str::contains("$a"))
        .stdout(predicate::str::contains("SLOW"))
        .stdout(predicate::str::contains("2704 atoms"))
        .stdout(predicate::str::contains("suggest"))
        .success();
}

#[test]
fn diagnose_quiet_on_healthy_rules() {
    let temp_dir = TempDir::new().unwrap();
    let input_file = temp_dir.child("rules.yar");
    input_file
        .write_str(
            r#"rule ok_rule { strings: $a = /abcd[0-9]efgh/ condition: $a }"#,
        )
        .unwrap();

    Command::new(cargo_bin!("yr"))
        .arg("diagnose")
        .arg(input_file.path())
        .assert()
        .stdout(predicate::str::contains("SLOW").not())
        .stdout(predicate::str::contains("0 slow pattern(s)"))
        .success();
}

#[test]
fn diagnose_all_patterns_includes_healthy() {
    let temp_dir = TempDir::new().unwrap();
    let input_file = temp_dir.child("rules.yar");
    input_file
        .write_str(
            r#"rule ok_rule { strings: $a = /abcdefgh.*/ condition: $a }"#,
        )
        .unwrap();

    // The pattern is not slow, so there is nothing to blame or to fix.
    Command::new(cargo_bin!("yr"))
        .arg("diagnose")
        .arg("--all-patterns")
        .arg(input_file.path())
        .assert()
        .stdout(predicate::str::contains("ok_rule"))
        .stdout(predicate::str::contains("$a"))
        .stdout(predicate::str::contains("no slowness detected"))
        .stdout(predicate::str::contains("culprit").not())
        .stdout(predicate::str::contains("suggest").not())
        .success();
}

/// With `--ignore-invalid-rules`, a broken file (including one that is not
/// valid UTF-8) is reported but the valid rules are still diagnosed.
#[test]
fn diagnose_ignore_invalid_rules_keeps_valid_rules() {
    let temp_dir = TempDir::new().unwrap();
    temp_dir
        .child("good.yar")
        .write_str(
            r#"rule slow_rule { strings: $a = /[A-Za-z]{2,}/ condition: $a }"#,
        )
        .unwrap();
    temp_dir.child("broken.yar").write_str("rule broken {").unwrap();
    temp_dir
        .child("binary.yar")
        .write_binary(b"rule bin { condition: \xff\xfe true }")
        .unwrap();

    // Without the flag any error is fatal.
    Command::new(cargo_bin!("yr"))
        .arg("diagnose")
        .arg(temp_dir.path())
        .assert()
        .failure()
        .stderr(predicate::str::contains("error(s) found"));

    Command::new(cargo_bin!("yr"))
        .arg("diagnose")
        .arg("--ignore-invalid-rules")
        .arg(temp_dir.path())
        .assert()
        .success()
        .stderr(predicate::str::contains("error"))
        .stdout(predicate::str::contains("slow_rule"))
        .stdout(predicate::str::contains("SLOW"));
}

#[test]
fn diagnose_json_output() {
    let temp_dir = TempDir::new().unwrap();
    let input_file = temp_dir.child("rules.yar");
    input_file
        .write_str(
            r#"rule slow_rule { strings: $a = /[A-Za-z]{2,}/ condition: $a }"#,
        )
        .unwrap();

    let output = Command::new(cargo_bin!("yr"))
        .arg("diagnose")
        .arg("--output-format=json")
        .arg(input_file.path())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let parsed: serde_json::Value =
        serde_json::from_slice(&output).expect("output is valid JSON");
    let entries = parsed.as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["rule"], "slow_rule");
    assert_eq!(entries[0]["pattern"], "$a");
    assert_eq!(entries[0]["slow"], true);
    assert_eq!(entries[0]["atoms"]["count"], 2704);
    assert_eq!(entries[0]["namespace"], "default");
}

#[test]
fn diagnose_reports_unicode_columns() {
    let temp_dir = TempDir::new().unwrap();
    let rules_file = temp_dir.child("unicode.yar");
    rules_file
        .write_str(
            "\nrule sample { /* café 😀 */ strings: $a = /[A-Za-z]{2,}/ condition: $a }",
        )
        .unwrap();

    let assert = Command::new(cargo_bin!("yr"))
        .args(["diagnose", "--output-format=json"])
        .arg(rules_file.path())
        .assert()
        .success();

    let report: serde_json::Value =
        serde_json::from_slice(&assert.get_output().stdout).unwrap();
    assert_eq!(report[0]["line"], 2);
    assert_eq!(report[0]["column"], 37);
}

/// Same-named rules in different namespaces stay apart, and a slow pattern
/// shared by two rules is reported for both, even though it is compiled
/// once.
#[test]
fn diagnose_reports_namespaces_and_shared_patterns() {
    let temp_dir = TempDir::new().unwrap();
    let first = temp_dir.child("first.yar");
    first
        .write_str(
            r#"rule same { strings: $a = /[A-Za-z]{2,}/ condition: $a }"#,
        )
        .unwrap();
    let second = temp_dir.child("second.yar");
    second
        .write_str(
            r#"rule same { strings: $b = /[A-Za-z]{2,}/ condition: $b }"#,
        )
        .unwrap();

    let output = Command::new(cargo_bin!("yr"))
        .arg("diagnose")
        .arg("--output-format=json")
        .arg("--path-as-namespace")
        .arg(first.path())
        .arg(second.path())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let parsed: serde_json::Value =
        serde_json::from_slice(&output).expect("output is valid JSON");
    let mut keys: Vec<(String, String)> = parsed
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            assert_eq!(e["slow"], true);
            let ns = e["namespace"].as_str().unwrap();
            let file_name = ns.rsplit(['/', '\\']).next().unwrap();
            (file_name.to_string(), e["pattern"].as_str().unwrap().to_string())
        })
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            ("first.yar".to_string(), "$a".to_string()),
            ("second.yar".to_string(), "$b".to_string()),
        ]
    );
}

/// Records produced while compiling an included file carry spans relative to
/// the included file, not to the top-level one.
#[test]
fn diagnose_attributes_patterns_to_included_file() {
    let temp_dir = TempDir::new().unwrap();
    temp_dir.child("main.yar").write_str(r#"include "big.yar""#).unwrap();
    // The comment pushes the pattern far beyond the end of main.yar.
    temp_dir
        .child("big.yar")
        .write_str(&format!(
            "// {}\nrule inc_slow {{ strings: $a = /[A-Za-z]{{2,}}/ \
             condition: $a }}\n",
            "x".repeat(400)
        ))
        .unwrap();

    Command::new(cargo_bin!("yr"))
        .arg("diagnose")
        .arg("main.yar")
        .current_dir(temp_dir.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("inc_slow"))
        .stdout(predicate::str::contains("big.yar:2:"))
        .stdout(predicate::str::contains("main.yar").not())
        .stdout(predicate::str::contains("/[A-Za-z]{2,}/"));

    let output = Command::new(cargo_bin!("yr"))
        .arg("diagnose")
        .arg("--output-format=json")
        .arg("main.yar")
        .current_dir(temp_dir.path())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let parsed: serde_json::Value =
        serde_json::from_slice(&output).expect("output is valid JSON");
    let entries = parsed.as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert!(entries[0]["file"].as_str().unwrap().ends_with("big.yar"));
    assert_eq!(entries[0]["line"], 2);
    assert!(entries[0]["source"].as_str().unwrap().contains("/[A-Za-z]{2,}/"));
}

#[cfg(not(feature = "rules-profiling"))]
#[test]
fn diagnose_scan_requires_profiling_feature() {
    let temp_dir = TempDir::new().unwrap();
    let rules_file = temp_dir.child("rules.yar");
    rules_file
        .write_str(
            r#"rule slow_rule { strings: $a = /[A-Za-z]{2,}/ condition: $a }"#,
        )
        .unwrap();
    let sample_file = temp_dir.child("sample.bin");
    sample_file.write_str("sample").unwrap();

    Command::new(cargo_bin!("yr"))
        .arg("diagnose")
        .arg("--scan")
        .arg(sample_file.path())
        .arg(rules_file.path())
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "requires that YARA-X is built with profiling support",
        ));
}

/// A rule with a statically slow pattern (`$a`) whose condition alone takes
/// well over the profiler's 100ms threshold on any host: two million loop
/// iterations, never true on a zero-filled sample. Upstream's own
/// `rules_profiling` test relies on half as many crossing the threshold.
/// The sample has no letters, so `$a` never matches and pattern search
/// stays cheap.
#[cfg(feature = "rules-profiling")]
const TIMED_RULE: &str = r#"
rule slow_rule {
  strings: $a = /[A-Za-z]{2,}/
  condition: for any i in (0..2000000) : (uint8(i % filesize) == 0xCC) or $a
}
"#;

#[cfg(feature = "rules-profiling")]
fn timed_rule_files(temp_dir: &TempDir) -> (ChildPath, ChildPath) {
    let rules_file = temp_dir.child("rules.yar");
    rules_file.write_str(TIMED_RULE).unwrap();
    let sample_file = temp_dir.child("sample.bin");
    sample_file.write_binary(&[0u8; 4096]).unwrap();
    (rules_file, sample_file)
}

#[cfg(feature = "rules-profiling")]
#[test]
fn diagnose_scan_json_output_is_a_single_object() {
    let temp_dir = TempDir::new().unwrap();
    let (rules_file, sample_file) = timed_rule_files(&temp_dir);

    let output = Command::new(cargo_bin!("yr"))
        .arg("diagnose")
        .arg("--output-format=json")
        .arg("--scan")
        .arg(sample_file.path())
        .arg(rules_file.path())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let parsed: serde_json::Value =
        serde_json::from_slice(&output).expect("output is valid JSON");
    let patterns = parsed["patterns"].as_array().unwrap();
    assert_eq!(patterns.len(), 1);
    assert_eq!(patterns[0]["rule"], "slow_rule");
    assert_eq!(parsed["skipped_samples"], 0);
    let slowest = parsed["slowest_rules"].as_array().unwrap();
    assert_eq!(slowest.len(), 1, "the timed rule must cross 100ms");
    let rule = &slowest[0];
    assert_eq!(rule["rule"], "slow_rule");
    assert_eq!(rule["namespace"], "default");
    assert!(rule["total_time_ns"].as_u64().unwrap() > 100_000_000);
    assert!(rule["condition_exec_time_ns"].as_u64().unwrap() > 0);
    assert!(rule["pattern_matching_time_ns"].is_u64());
    assert_eq!(rule["slow_patterns"], serde_json::json!(["$a"]));
}

#[cfg(feature = "rules-profiling")]
#[test]
fn diagnose_scan_reports_rule_timing() {
    let temp_dir = TempDir::new().unwrap();
    let (rules_file, sample_file) = timed_rule_files(&temp_dir);

    Command::new(cargo_bin!("yr"))
        .arg("diagnose")
        .arg("--scan")
        .arg(sample_file.path())
        .arg(rules_file.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("slowest rules while scanning"))
        .stdout(predicate::str::contains("rule default:slow_rule"))
        .stdout(predicate::str::contains(
            "statically-flagged slow patterns in this rule: $a",
        ))
        .stdout(predicate::str::contains("100ms profiling threshold").not());
}

#[cfg(feature = "rules-profiling")]
#[test]
fn diagnose_scan_fails_on_missing_sample_path() {
    let temp_dir = TempDir::new().unwrap();
    let rules_file = temp_dir.child("rules.yar");
    rules_file
        .write_str(
            r#"rule slow_rule { strings: $a = /[A-Za-z]{2,}/ condition: $a }"#,
        )
        .unwrap();

    Command::new(cargo_bin!("yr"))
        .arg("diagnose")
        .arg("--scan")
        .arg(temp_dir.child("does-not-exist").path())
        .arg(rules_file.path())
        .assert()
        .failure()
        .stderr(predicate::str::contains("can't open"));
}

#[cfg(feature = "rules-profiling")]
#[test]
fn diagnose_scan_fails_on_empty_sample_directory() {
    let rules_dir = TempDir::new().unwrap();
    let rules_file = rules_dir.child("rules.yar");
    rules_file.write_str("rule sample { condition: true }").unwrap();
    let sample_dir = TempDir::new().unwrap();

    Command::new(cargo_bin!("yr"))
        .args(["diagnose", "--output-format=json", "--scan"])
        .arg(sample_dir.path())
        .arg(rules_file.path())
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::contains("no sample files found"));
}

/// An unreadable sample is reported and skipped; the remaining samples are
/// still scanned and the output stays valid JSON.
#[cfg(all(feature = "rules-profiling", unix))]
#[test]
fn diagnose_scan_skips_unreadable_sample() {
    use std::os::unix::fs::PermissionsExt;

    let temp_dir = TempDir::new().unwrap();
    let rules_file = temp_dir.child("rules.yar");
    rules_file
        .write_str(
            r#"rule slow_rule { strings: $a = /[A-Za-z]{2,}/ condition: $a }"#,
        )
        .unwrap();
    let samples = temp_dir.child("samples");
    samples.create_dir_all().unwrap();
    samples.child("good.bin").write_str("The quick brown fox").unwrap();
    let locked = samples.child("locked.bin");
    locked.write_str("The lazy dog").unwrap();
    std::fs::set_permissions(
        locked.path(),
        std::fs::Permissions::from_mode(0o000),
    )
    .unwrap();

    // Permissions don't apply to root; nothing to test in that case.
    if std::fs::read(locked.path()).is_ok() {
        return;
    }

    let output = Command::new(cargo_bin!("yr"))
        .arg("diagnose")
        .arg("--output-format=json")
        .arg("--scan")
        .arg(samples.path())
        .arg(rules_file.path())
        .assert()
        .success()
        .stderr(predicate::str::contains("locked.bin"))
        .get_output()
        .stdout
        .clone();

    let parsed: serde_json::Value =
        serde_json::from_slice(&output).expect("output is valid JSON");
    assert_eq!(parsed["skipped_samples"], 1);
    assert_eq!(parsed["patterns"].as_array().unwrap().len(), 1);

    Command::new(cargo_bin!("yr"))
        .arg("diagnose")
        .arg("--scan")
        .arg(samples.path())
        .arg(rules_file.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("1 sample file(s) skipped"));

    // When no sample at all can be scanned the command fails.
    std::fs::remove_file(samples.child("good.bin").path()).unwrap();
    Command::new(cargo_bin!("yr"))
        .arg("diagnose")
        .arg("--scan")
        .arg(samples.path())
        .arg(rules_file.path())
        .assert()
        .failure()
        .stderr(predicate::str::contains("could be scanned"));

    std::fs::set_permissions(
        locked.path(),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
}
