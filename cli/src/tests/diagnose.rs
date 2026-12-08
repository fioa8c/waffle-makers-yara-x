use assert_cmd::{Command, cargo_bin};
use assert_fs::TempDir;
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
            r#"rule ok_rule { strings: $a = /abcd[0-9]efgh/ condition: $a }"#,
        )
        .unwrap();

    Command::new(cargo_bin!("yr"))
        .arg("diagnose")
        .arg("--all-patterns")
        .arg(input_file.path())
        .assert()
        .stdout(predicate::str::contains("ok_rule"))
        .stdout(predicate::str::contains("$a"))
        .success();
}

#[test]
fn diagnose_fails_on_compile_error() {
    let temp_dir = TempDir::new().unwrap();
    let input_file = temp_dir.child("rules.yar");
    input_file.write_str("rule broken {").unwrap();

    Command::new(cargo_bin!("yr"))
        .arg("diagnose")
        .arg(input_file.path())
        .assert()
        .failure();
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

#[cfg(feature = "rules-profiling")]
#[test]
fn diagnose_scan_json_output_is_a_single_object() {
    let temp_dir = TempDir::new().unwrap();
    let rules_file = temp_dir.child("rules.yar");
    rules_file
        .write_str(
            r#"rule slow_rule { strings: $a = /[A-Za-z]{2,}/ condition: $a }"#,
        )
        .unwrap();
    let sample_file = temp_dir.child("sample.bin");
    sample_file
        .write_str(
            &"The quick brown fox jumps over the lazy dog. ".repeat(2000),
        )
        .unwrap();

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
    // Only rules above the profiler's 100ms threshold are listed, so the
    // array can legitimately be empty on a fast host.
    for rule in parsed["slowest_rules"].as_array().unwrap() {
        assert_eq!(rule["rule"], "slow_rule");
        assert!(rule["namespace"].is_string());
        assert!(rule["total_time_ns"].is_u64());
        assert!(rule["condition_exec_time_ns"].is_u64());
        assert!(rule["pattern_matching_time_ns"].is_u64());
        assert_eq!(rule["slow_patterns"], serde_json::json!(["$a"]));
    }
}

#[cfg(feature = "rules-profiling")]
#[test]
fn diagnose_scan_reports_rule_timing() {
    let temp_dir = TempDir::new().unwrap();
    let rules_file = temp_dir.child("rules.yar");
    rules_file
        .write_str(
            r#"rule slow_rule { strings: $a = /[A-Za-z]{2,}/ condition: $a }"#,
        )
        .unwrap();
    let sample_file = temp_dir.child("sample.bin");
    sample_file
        .write_str(
            &"The quick brown fox jumps over the lazy dog. ".repeat(2000),
        )
        .unwrap();

    // `slowest_rules` only reports rules above a 100ms cumulative threshold,
    // so depending on the host speed either the report or the threshold
    // message is printed.
    Command::new(cargo_bin!("yr"))
        .arg("diagnose")
        .arg("--scan")
        .arg(sample_file.path())
        .arg(rules_file.path())
        .assert()
        .success()
        .stdout(
            predicate::str::contains("slowest rules while scanning")
                .or(predicate::str::contains("100ms profiling threshold")),
        )
        .stdout(predicate::str::contains("slow_rule"));
}
