# CLI and profiling audit

This report records five findings from the audit of `yr scan`, `yr diagnose`, and rule profiling. [PR #10](https://github.com/fioa8c/waffle-makers-yara-x/pull/10) contains the fixes. The results below were verified locally on macOS ARM64 against `main` at [`8e12ac87`](https://github.com/fioa8c/waffle-makers-yara-x/commit/8e12ac873ba461686db1e4f287210db9c3aa7c6f).

## Findings and regression coverage

| Finding | Behavior verified on `main` |
| --- | --- |
| `yr scan --profiling` appended a text report to JSON and NDJSON on stdout. | Both formats parse successfully. The profiling report goes to stderr in structured modes. |
| A malformed glob such as `--filter '['` could return success with an empty result. | The command exits with code 1 and reports the invalid glob before writing scan output. |
| Multiple declarations of the same compiled pattern within one rule inflated profiling totals. | Each compiled pattern is counted once per rule, including in per-file attribution. The fix brings the deterministic fixture from 130 ms to 70 ms, below the 100 ms ranking threshold. |
| `yr diagnose --scan` accepted an empty sample directory. | The command exits with code 1 and explains that no sample files were found. |
| `yr diagnose` reported byte columns for UTF-8 source. | The diagnostic column counts characters, matching the compiler. The Unicode fixture reports line 2, column 37. |

All five regression tests passed after the fixes were merged. The existing healthy-pattern fix also passed in the compiler and CLI. A healthy pattern shown by `--all-patterns` has no slowness causes or suggestions.

## Validation results

| Check | Result |
| --- | --- |
| Workspace tests with `rules-profiling` | 675 passed, 0 failed, 11 ignored |
| CLI tests with `rules-profiling` | 113 passed, 0 failed |
| CLI tests without `rules-profiling` | 106 passed, 0 failed |
| Formatting check | Passed |
| Standard CI Clippy check | Passed |

Each CLI suite used a freshly built `yr` binary with the same feature configuration as its test harness. The build without profiling also verified that `yr diagnose --scan` reports the requirement for profiling support.

Run these commands from the repository root. Build and test each CLI configuration in the order shown because both builds write to `target/debug/yr`.

```sh
cargo test --offline --locked --features=rules-profiling

cargo build --offline --locked --features=rules-profiling --bin yr
CARGO_BIN_EXE_yr="$PWD/target/debug/yr" \
  cargo test --offline --locked -p yara-x-cli --bin yr --features=rules-profiling

cargo build --offline --locked -p yara-x-cli --bin yr
CARGO_BIN_EXE_yr="$PWD/target/debug/yr" \
  cargo test --offline --locked -p yara-x-cli --bin yr

cargo fmt --all --check
cargo clippy --offline --locked --tests --no-deps -- --deny clippy::all
```

See the [final validation comment on PR #10](https://github.com/fioa8c/waffle-makers-yara-x/pull/10#issuecomment-8104593301).
