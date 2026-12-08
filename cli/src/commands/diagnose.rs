use std::collections::HashMap;
use std::fs;
#[cfg(feature = "rules-profiling")]
use std::path::Path;
use std::path::PathBuf;
#[cfg(feature = "rules-profiling")]
use std::time::Duration;

use anyhow::{Context, bail};
use clap::{Arg, ArgAction, ArgMatches, Command, arg};
use yansi::Color::{Cyan, Red};
use yansi::Paint;

use yara_x::SourceCode;
use yara_x::diagnostics::{
    AtomStats, Culprit, PatternDiagnostics, SlowReason,
};

use crate::commands::{
    compilation_args, create_compiler, get_external_vars,
    path_with_namespace_parser,
};
use crate::config::Config;
use crate::walk::Walker;

pub fn diagnose() -> Command {
    super::command("diagnose")
        .about("Explain why patterns are slow")
        .long_about(
            "Compiles the rules with diagnostics collection enabled and \
             reports, for each slow pattern, which heuristic flagged it, \
             the atoms extracted from it, the sub-expression that hurts \
             atom extraction, and a fix suggestion.",
        )
        .arg(
            Arg::new("[NAMESPACE:]RULES_PATH")
                .required(true)
                .help("Path to a YARA source file or directory (optionally prefixed with a namespace)")
                .value_parser(path_with_namespace_parser)
                .action(ArgAction::Append),
        )
        .args(itertools::merge(
            compilation_args(),
            [
                arg!(--"all-patterns")
                    .help("Report every analyzed pattern, not only slow ones"),
                arg!(--"output-format" <FORMAT>)
                    .help("Output format")
                    .value_parser(["text", "json"])
                    .default_value("text"),
                // Always defined so the CLI (and the generated man pages)
                // don't depend on the `rules-profiling` feature; `exec_diagnose`
                // reports an error if it's used without that feature.
                arg!(--"scan" <SAMPLE_PATH>)
                    .help(
                        "Scan a sample file or directory and report per-rule \
                         timing alongside the static findings. With \
                         --output-format=json the output becomes a single \
                         object with the keys `patterns` (the usual array), \
                         `slowest_rules` and `skipped_samples`. Samples that \
                         can't be read or scanned are reported on stderr and \
                         skipped. Requires a build with profiling support",
                    )
                    .value_parser(clap::value_parser!(PathBuf)),
            ],
        ))
}

/// Resolves the text of the source file a diagnostics record refers to.
///
/// Each record carries the origin of the file its span is relative to. For
/// the top-level files passed to the compiler the text is already known; for
/// files pulled in by `include` it is read from disk on first use. Results
/// (including failures) are cached.
struct SourceResolver {
    cache: HashMap<String, Option<String>>,
}

impl SourceResolver {
    fn new() -> Self {
        Self { cache: HashMap::new() }
    }

    /// Registers the already-known text of a top-level source.
    fn add(&mut self, origin: String, content: String) {
        self.cache.insert(origin, Some(content));
    }

    fn content(&mut self, origin: &str) -> Option<&str> {
        self.cache
            .entry(origin.to_string())
            .or_insert_with(|| fs::read_to_string(origin).ok())
            .as_deref()
    }
}

/// Where a diagnostics record points to. `line_col` and `text` are `None`
/// when the source file can't be resolved or the span doesn't fit in it.
struct Location {
    file: Option<String>,
    line_col: Option<(usize, usize)>,
    text: Option<String>,
}

fn locate(resolver: &mut SourceResolver, d: &PatternDiagnostics) -> Location {
    let file = d.origin.clone();
    let content = file.as_deref().and_then(|origin| resolver.content(origin));
    let (line_col, text) = match content {
        Some(content) => (
            line_col(content, d.span.start()),
            content.get(d.span.start()..d.span.end()).map(str::to_string),
        ),
        None => (None, None),
    };
    Location { file, line_col, text }
}

pub fn exec_diagnose(
    args: &ArgMatches,
    config: &Config,
) -> anyhow::Result<()> {
    let rules_path = args
        .get_many::<(Option<String>, PathBuf)>("[NAMESPACE:]RULES_PATH")
        .unwrap();
    let all_patterns = args.get_flag("all-patterns");
    let ignore_invalid_rules = args.get_flag("ignore-invalid-rules");

    if args.contains_id("scan") && !cfg!(feature = "rules-profiling") {
        bail!(
            "{} requires that YARA-X is built with profiling support.\n\nUse {}.",
            Paint::bold("--scan"),
            Paint::cyan("`cargo build --release --features=rules-profiling`")
        );
    }

    let json_output =
        args.get_one::<String>("output-format").unwrap() == "json";

    let external_vars = get_external_vars(args);
    let mut compiler = create_compiler(external_vars, args, config)?;
    compiler.collect_pattern_diagnostics(true);

    let mut resolver = SourceResolver::new();

    for (namespace, path) in rules_path {
        let mut w = Walker::path(path);
        w.filter("**/*.yar");
        w.filter("**/*.yara");

        compiler.new_namespace(namespace.as_deref().unwrap_or("default"));

        w.walk(
            |file_path| {
                // Read as bytes, like `compile_rules`: a file that is not
                // valid UTF-8 becomes a compile error (which
                // `--ignore-invalid-rules` can skip) instead of a read error.
                let content = fs::read(file_path).with_context(|| {
                    format!("can not read `{}`", file_path.display())
                })?;

                let origin = file_path.to_string_lossy().into_owned();

                let src = SourceCode::from(content.as_slice())
                    .with_origin(origin.as_str());

                if args.get_flag("path-as-namespace") {
                    compiler.new_namespace(&origin);
                }

                let _ = compiler.add_source(src);

                // Only valid UTF-8 text can be used to locate spans; for any
                // other file the location is reported without line/column.
                if let Ok(text) = String::from_utf8(content) {
                    resolver.add(origin, text);
                }

                Ok(())
            },
            Err,
        )?;
    }

    for error in compiler.errors() {
        eprintln!("{error}");
    }

    // Same contract as `compile_rules`: without `--ignore-invalid-rules` any
    // compilation error is fatal; with it, the rules that compiled correctly
    // are diagnosed (the errors are still reported above).
    if !compiler.errors().is_empty() && !ignore_invalid_rules {
        bail!("{} error(s) found", compiler.errors().len());
    }

    // Cloned because `--scan` consumes the compiler via `build()`.
    let diags: Vec<PatternDiagnostics> =
        compiler.pattern_diagnostics().to_vec();

    let selected: Vec<&PatternDiagnostics> = diags
        .iter()
        .filter(|d| all_patterns || d.slow_reason.is_some())
        .collect();

    if json_output {
        let entries = json_entries(&selected, &mut resolver);

        #[cfg(feature = "rules-profiling")]
        if let Some(sample_path) = args.get_one::<PathBuf>("scan") {
            // With `--scan` the output is a single JSON object, so it
            // remains valid JSON when per-rule timing is included.
            let sample_scan = scan_sample(compiler, sample_path)?;
            let slowest_rules: Vec<serde_json::Value> = sample_scan
                .timings
                .iter()
                .map(|t| {
                    serde_json::json!({
                        "namespace": t.namespace,
                        "rule": t.rule,
                        "total_time_ns": nanos(t.condition + t.patterns),
                        "condition_exec_time_ns": nanos(t.condition),
                        "pattern_matching_time_ns": nanos(t.patterns),
                        "slow_patterns":
                            slow_idents(&diags, &t.namespace, &t.rule),
                    })
                })
                .collect();
            print_json_value(&serde_json::json!({
                "patterns": entries,
                "slowest_rules": slowest_rules,
                "skipped_samples": sample_scan.skipped,
            }));
            return Ok(());
        }

        print_json_value(&serde_json::Value::Array(entries));
    } else {
        print_text(&selected, &mut resolver);
        let num_slow =
            diags.iter().filter(|d| d.slow_reason.is_some()).count();
        println!(
            "{} slow pattern(s) found, {} pattern(s) analyzed",
            num_slow,
            diags.len()
        );

        #[cfg(feature = "rules-profiling")]
        if let Some(sample_path) = args.get_one::<PathBuf>("scan") {
            let sample_scan = scan_sample(compiler, sample_path)?;
            print_scan_text(sample_path, &sample_scan.timings, &diags);
            if sample_scan.skipped > 0 {
                println!(
                    "{} sample file(s) skipped because they could not be \
                     read or scanned (see warnings above)",
                    sample_scan.skipped
                );
            }
        }
    }

    Ok(())
}

fn print_json_value(value: &serde_json::Value) {
    println!("{}", serde_json::to_string_pretty(value).unwrap());
}

/// Returns the 1-based (line, column) of a byte offset within `content`, or
/// `None` if the offset is out of range.
fn line_col(content: &str, offset: usize) -> Option<(usize, usize)> {
    let before = content.as_bytes().get(..offset)?;
    let line = before.iter().filter(|&&b| b == b'\n').count() + 1;
    let line_start =
        before.iter().rposition(|&b| b == b'\n').map(|p| p + 1).unwrap_or(0);
    Some((line, offset - line_start + 1))
}

/// Culprits with their rendered text deduplicated, preserving order.
fn unique_culprits(d: &PatternDiagnostics) -> Vec<&Culprit> {
    let mut seen = Vec::new();
    d.culprits
        .iter()
        .filter(|c| {
            let text = culprit_text(c);
            if seen.contains(&text) {
                false
            } else {
                seen.push(text);
                true
            }
        })
        .collect()
}

fn verdict(d: &PatternDiagnostics) -> String {
    match &d.slow_reason {
        Some(SlowReason::NoAtoms) => {
            "no atoms could be extracted; the pattern must be verified at \
             every byte of the scanned data"
                .to_string()
        }
        Some(SlowReason::ZeroLengthAtom) => {
            "a zero-length atom was extracted; this is an exceptionally \
             extreme case that may severely degrade scanning throughput"
                .to_string()
        }
        Some(SlowReason::SingleShortAtom { len }) => {
            format!("the only extracted atom is just {len} byte(s) long")
        }
        Some(SlowReason::MinAtomTooShort { min, count }) => format!(
            "{count} atoms extracted, the shortest is only {min} byte(s) long"
        ),
        Some(SlowReason::TooManyShortAtoms { count }) => {
            format!("{count} atoms extracted, all only 2 bytes long")
        }
        Some(SlowReason::CommonByteRepetition) => {
            "the pattern is a repetition of a very common byte, which \
             appears in huge runs in many files"
                .to_string()
        }
        None => "no slowness detected".to_string(),
    }
}

/// Removes regex-engine flag-group wrappers like `(?-u:...)`, `(?u:...)`,
/// `(?s:...)` or `(?i:...)` that `regex_syntax`'s HIR printer inserts but a
/// YARA author never wrote, e.g. `(?-u:[A-Za-z]){2,}` -> `[A-Za-z]{2,}`.
fn strip_flag_groups(expr: &str) -> String {
    let bytes = expr.as_bytes();
    let mut out = String::with_capacity(expr.len());
    // Stack entry: true = this open paren belongs to a dropped flag group.
    let mut stack: Vec<bool> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        // Track whether the current byte is preceded by an unescaped backslash.
        let escaped = i > 0 && bytes[i - 1] == b'\\' && {
            // Count consecutive preceding backslashes; odd count → escaped.
            let n =
                bytes[..i].iter().rev().take_while(|&&b| b == b'\\').count();
            n % 2 == 1
        };

        if !escaped && bytes[i] == b'(' {
            // Detect `(?<flags>:` where <flags> is a non-empty run of [iusmx-].
            let rest = &expr[i..];
            let flag_len = rest
                .strip_prefix("(?")
                .and_then(|r| {
                    r.find(':').filter(|&n| {
                        n > 0 && r[..n].chars().all(|c| "iusmx-".contains(c))
                    })
                })
                .map(|n| 2 + n + 1); // "(?".len() + flags.len() + ":".len()

            if let Some(skip) = flag_len {
                stack.push(true);
                i += skip;
                continue;
            }
            stack.push(false);
            out.push('(');
        } else if !escaped && bytes[i] == b')' {
            if stack.pop() != Some(true) {
                out.push(')');
            }
            // else: closing paren of a dropped flag group — skip it
        } else {
            // Push the next full Unicode scalar (handles multibyte chars).
            let ch = expr[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        i += 1;
    }
    out
}

fn culprit_text(c: &Culprit) -> String {
    match c {
        Culprit::UnboundedRepetitionAtEdge { leading, expr } => format!(
            "`{}` — unbounded repetition at the {} of the pattern prevents \
             atom anchoring",
            strip_flag_groups(expr),
            if *leading { "start" } else { "end" }
        ),
        Culprit::LargeClassRepetition { class_size, min_rep, expr } => {
            format!(
                "`{}` — repetition (min {min_rep}) of a \
                 {class_size}-element class forces every combination to \
                 become an atom",
                strip_flag_groups(expr)
            )
        }
        Culprit::ShortAlternationBranch { min_branch_len, expr } => format!(
            "`{}` — the shortest alternation branch is only \
             {min_branch_len} byte(s), capping the atom length",
            strip_flag_groups(expr)
        ),
        Culprit::NestedUnboundedRepetition { expr } => format!(
            "`{}` — nested unbounded repetitions produce no usable atoms",
            strip_flag_groups(expr)
        ),
        Culprit::ShortFixedRegion { len } => format!(
            "a fixed region of only {len} byte(s) sits next to an \
             arbitrary gap"
        ),
    }
}

fn culprit_suggestion(c: &Culprit) -> &'static str {
    match c {
        Culprit::UnboundedRepetitionAtEdge { leading: true, .. } => {
            "a repetition at the start of the pattern cannot be anchored; \
             add fixed bytes before it, or if the whole pattern is one \
             repetition, narrow the repeated class or raise its minimum count"
        }
        Culprit::UnboundedRepetitionAtEdge { leading: false, .. } => {
            "remove the trailing repetition or bound it (e.g. `{0,N}`)"
        }
        Culprit::LargeClassRepetition { .. } => {
            "add at least 4 fixed bytes next to the class repetition, or \
             narrow the character class"
        }
        Culprit::ShortAlternationBranch { .. } => {
            "make every alternation branch at least 4 bytes long, or move \
             the alternation away from the only fixed part of the pattern"
        }
        Culprit::NestedUnboundedRepetition { .. } => {
            "flatten nested repetitions (e.g. replace `(\\w+)*` with `\\w*`)"
        }
        Culprit::ShortFixedRegion { .. } => {
            "extend the fixed bytes around the gap to at least 4 bytes, or \
             split the pattern in two and combine them in the condition"
        }
    }
}

fn reason_suggestion(r: &SlowReason) -> &'static str {
    match r {
        SlowReason::CommonByteRepetition => {
            "anchor the pattern to nearby distinctive bytes, use a fixed \
             offset (e.g. `$a at 0`), or add xor/fullword/base64 modifiers \
             if applicable"
        }
        SlowReason::TooManyShortAtoms { .. } => {
            "raise the minimum repetition count or add a fixed \
             prefix/suffix so longer atoms can be extracted"
        }
        _ => {
            "add at least 4 consecutive fixed bytes (outside any class, \
             alternation or repetition) anywhere in the pattern"
        }
    }
}

fn atoms_line(stats: &AtomStats) -> String {
    let samples = stats
        .samples
        .iter()
        .map(|s| format!("\"{}\"", s.as_slice().escape_ascii()))
        .collect::<Vec<_>>()
        .join(" ");
    let ellipsis = if stats.count > stats.samples.len() { " …" } else { "" };
    format!(
        "{} atoms, len min={} max={}, exact={}   sample: {}{}",
        stats.count,
        stats.min_len,
        stats.max_len,
        stats.exact_count,
        samples,
        ellipsis
    )
}

fn print_text(
    selected: &[&PatternDiagnostics],
    resolver: &mut SourceResolver,
) {
    for d in selected {
        let loc = locate(resolver, d);
        let status = if d.slow_reason.is_some() {
            "SLOW".paint(Red).bold().to_string()
        } else {
            "OK".paint(Cyan).to_string()
        };
        let file = loc.file.as_deref().unwrap_or("<unknown file>");
        let position = match loc.line_col {
            Some((line, col)) => format!("{file}:{line}:{col}"),
            None => file.to_string(),
        };
        // Rules in the default namespace keep the plain `rule NAME` form.
        let rule = if d.namespace == "default" {
            d.rule_name.clone()
        } else {
            format!("{}:{}", d.namespace, d.rule_name)
        };
        println!(
            "rule {} — {} is {}    {}",
            rule.bold(),
            d.pattern_ident.bold(),
            status,
            position
        );
        if let Some(text) = &loc.text {
            println!("  pattern : {text}");
        }
        println!("  verdict : {}", verdict(d));
        if let Some(stats) = &d.atom_stats {
            println!("  atoms   : {}", atoms_line(stats));
        }
        for culprit in unique_culprits(d) {
            println!("  culprit : {}", culprit_text(culprit));
            println!("  suggest : {}", culprit_suggestion(culprit));
        }
        if d.culprits.is_empty()
            && let Some(reason) = &d.slow_reason
        {
            println!("  suggest : {}", reason_suggestion(reason));
        }
        println!();
    }
}

fn json_entries(
    selected: &[&PatternDiagnostics],
    resolver: &mut SourceResolver,
) -> Vec<serde_json::Value> {
    selected
        .iter()
        .map(|d| {
            let loc = locate(resolver, d);
            let culprits = unique_culprits(d);
            serde_json::json!({
                "namespace": d.namespace,
                "rule": d.rule_name,
                "pattern": d.pattern_ident,
                "file": loc.file,
                "line": loc.line_col.map(|(line, _)| line),
                "column": loc.line_col.map(|(_, col)| col),
                "source": loc.text,
                "slow": d.slow_reason.is_some(),
                "verdict": verdict(d),
                "atoms": d.atom_stats.as_ref().map(|s| serde_json::json!({
                    "count": s.count,
                    "min_len": s.min_len,
                    "max_len": s.max_len,
                    "exact": s.exact_count,
                    "samples": s.samples
                        .iter()
                        .map(|b| b.as_slice().escape_ascii().to_string())
                        .collect::<Vec<_>>(),
                })),
                "culprits": culprits.iter().map(|c| serde_json::json!({
                    "detail": culprit_text(c),
                    "suggestion": culprit_suggestion(c),
                })).collect::<Vec<_>>(),
                "suggestion": d.slow_reason.as_ref()
                    .map(|r| reason_suggestion(r)),
            })
        })
        .collect()
}

/// Cumulative time spent by a rule while scanning the `--scan` samples.
#[cfg(feature = "rules-profiling")]
struct RuleTiming {
    namespace: String,
    rule: String,
    condition: Duration,
    patterns: Duration,
}

#[cfg(feature = "rules-profiling")]
fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// Identifiers of the statically-flagged slow patterns of the rule `rule`
/// in `namespace`. Patterns shared with other rules are included: the
/// compiler records them for every rule that declares them.
#[cfg(feature = "rules-profiling")]
fn slow_idents<'a>(
    diags: &'a [PatternDiagnostics],
    namespace: &str,
    rule: &str,
) -> Vec<&'a str> {
    let mut idents: Vec<&str> = diags
        .iter()
        .filter(|d| {
            d.namespace == namespace
                && d.rule_name == rule
                && d.slow_reason.is_some()
        })
        .map(|d| d.pattern_ident.as_str())
        .collect();
    idents.sort_unstable();
    idents.dedup();
    idents
}

/// Result of scanning the `--scan` samples.
#[cfg(feature = "rules-profiling")]
struct SampleScan {
    /// The (up to 20) slowest rules above the profiler's 100ms threshold.
    timings: Vec<RuleTiming>,
    /// Sample files that could not be read or failed to scan. Each one was
    /// reported on stderr and is not fully reflected in `timings`.
    skipped: usize,
}

/// Scans `sample_path` with the compiled rules and returns the (up to 20)
/// slowest rules. Only rules above the profiler's 100ms cumulative
/// threshold are returned.
///
/// A sample that can't be read or fails to scan is reported on stderr and
/// skipped, so one bad file doesn't discard the timings of the others. It is
/// an error if `sample_path` itself can't be opened, or if no sample could be
/// scanned at all.
#[cfg(feature = "rules-profiling")]
fn scan_sample(
    compiler: yara_x::Compiler,
    sample_path: &Path,
) -> anyhow::Result<SampleScan> {
    sample_path
        .metadata()
        .with_context(|| format!("can't open `{}`", sample_path.display()))?;

    let rules = compiler.build();
    let mut scanner = yara_x::Scanner::new(&rules);
    let mut scanned = 0_usize;
    let mut skipped = 0_usize;

    let w = Walker::path(sample_path);
    w.walk(
        |file_path| {
            let data = fs::read(file_path).with_context(|| {
                format!("can not read `{}`", file_path.display())
            })?;
            scanner.scan(&data).with_context(|| {
                format!("error scanning `{}`", file_path.display())
            })?;
            scanned += 1;
            Ok(())
        },
        |err| {
            eprintln!("{} {:#}", "warning:".paint(Red).bold(), err);
            skipped += 1;
            Ok(())
        },
    )?;

    if scanned == 0 && skipped > 0 {
        bail!(
            "none of the {} sample file(s) in `{}` could be scanned",
            skipped,
            sample_path.display()
        );
    }

    let timings = scanner
        .slowest_rules(20)
        .into_iter()
        .map(|p| RuleTiming {
            namespace: p.namespace.to_string(),
            rule: p.rule.to_string(),
            condition: p.condition_exec_time,
            patterns: p.pattern_matching_time,
        })
        .collect();

    Ok(SampleScan { timings, skipped })
}

#[cfg(feature = "rules-profiling")]
fn print_scan_text(
    sample_path: &Path,
    timings: &[RuleTiming],
    diags: &[PatternDiagnostics],
) {
    if timings.is_empty() {
        println!(
            "no rule exceeded the 100ms profiling threshold while \
             scanning `{}`",
            sample_path.display()
        );
        return;
    }

    let total: Duration =
        timings.iter().map(|t| t.condition + t.patterns).sum();

    println!("slowest rules while scanning `{}`:", sample_path.display());
    for t in timings {
        let rule_time = t.condition + t.patterns;
        let pct = if total.as_nanos() > 0 {
            rule_time.as_nanos() as f64 / total.as_nanos() as f64 * 100.0
        } else {
            0.0
        };
        println!(
            "rule {}:{} — {:.2?} ({:.0}% of top-20 time; condition \
             {:.2?}, patterns {:.2?})",
            t.namespace, t.rule, rule_time, pct, t.condition, t.patterns,
        );
        let idents = slow_idents(diags, &t.namespace, &t.rule);
        if !idents.is_empty() {
            println!(
                "  statically-flagged slow patterns in this rule: {} \
                 (details above)",
                idents.join(", ")
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::strip_flag_groups;

    #[test]
    fn strips_flag_groups() {
        assert_eq!(strip_flag_groups("(?-u:[A-Za-z]){2,}"), "[A-Za-z]{2,}");
        assert_eq!(strip_flag_groups("(?s:.)*abc"), ".*abc");
        assert_eq!(strip_flag_groups("(?i:(?-u:ab)|cd)"), "ab|cd");
        // Non-flag groups are preserved.
        assert_eq!(strip_flag_groups("(abc)+"), "(abc)+");
        assert_eq!(strip_flag_groups("(?:abc)+"), "(?:abc)+");
        // Escaped parens are literal.
        assert_eq!(strip_flag_groups(r"\(?-u:x\)"), r"\(?-u:x\)");
        // Plain text untouched.
        assert_eq!(strip_flag_groups("abcd"), "abcd");
    }

    /// The `--scan` join matches on namespace and rule name, and finds
    /// slow patterns that a rule shares with an earlier rule.
    #[cfg(feature = "rules-profiling")]
    #[test]
    fn slow_idents_joins_on_namespace_and_rule() {
        use super::slow_idents;

        let mut compiler = yara_x::Compiler::new();
        compiler.collect_pattern_diagnostics(true);
        compiler
            .add_source(
                r#"rule same { strings: $slow = /[A-Za-z]{2,}/ condition: $slow }"#,
            )
            .unwrap();
        compiler.new_namespace("other");
        compiler
            .add_source(
                r#"rule same { strings: $ok = /abcd[0-9]efgh/ condition: $ok }
                   rule reuse { strings: $s = /[A-Za-z]{2,}/ condition: $s }"#,
            )
            .unwrap();
        let diags = compiler.pattern_diagnostics();

        assert_eq!(slow_idents(diags, "default", "same"), ["$slow"]);
        // Same rule name, other namespace: its pattern is healthy.
        assert!(slow_idents(diags, "other", "same").is_empty());
        // Shares the slow pattern compiled for `default:same`.
        assert_eq!(slow_idents(diags, "other", "reuse"), ["$s"]);
    }
}
