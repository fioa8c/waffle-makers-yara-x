/*! Structured diagnostics about pattern slowness.

When diagnostics collection is enabled with
[`crate::Compiler::collect_pattern_diagnostics`], the compiler records one
[`PatternDiagnostics`] entry per compiled regexp/hex pattern segment, built
from the same extracted atoms used by the scanner. These records power the
`yr diagnose` command.

Diagnostics are recorded for patterns that go through the regexp/hex
compilation pipeline. Plain text patterns and regexps that are literals
(or alternations of literals) are compiled through a simpler path that
extracts trivially good atoms; they are only covered by the
common-byte-repetition check.
*/

pub(crate) mod hir_analysis;

use std::borrow::Borrow;

use yara_x_parser::Span;

use crate::compiler::PatternId;
use crate::compiler::report::ReportBuilder;
use crate::re::RegexpAtom;
use crate::re::hir::Hir;

/// Maximum number of sample atoms stored in [`AtomStats::samples`].
pub const MAX_SAMPLE_ATOMS: usize = 8;

/// Diagnostic record for a single compiled pattern (or pattern segment).
///
/// Hex patterns with large gaps (e.g. `{ 01 02 03 [0-2000] 04 05 06 }`) are
/// split into chained segments before compilation; each segment produces its
/// own record with the same `rule_name`/`pattern_ident`/`span`.
///
/// When several rules declare the same pattern, it is compiled once, but
/// each declaration gets its own records, so `(namespace, rule_name)` always
/// names a rule that uses the pattern.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct PatternDiagnostics {
    /// Namespace of the rule the pattern belongs to (`default` unless the
    /// rules were added with [`crate::Compiler::new_namespace`]).
    pub namespace: String,
    /// Name of the rule the pattern belongs to.
    pub rule_name: String,
    /// Pattern identifier, e.g. `$a`.
    pub pattern_ident: String,
    /// Span of the pattern declaration in the source file.
    pub span: Span,
    /// Origin of the source file that `span` is relative to, as given to
    /// [`crate::SourceCode::with_origin`]. For files pulled in by `include`
    /// this is the path of the included file as resolved by the compiler (it
    /// may be relative to the working directory), not the top-level one.
    /// `None` if the source was added without an origin.
    pub origin: Option<String>,
    /// Why the pattern is slow. `None` means the pattern is not slow.
    pub slow_reason: Option<SlowReason>,
    /// Statistics about the atoms extracted from the pattern. `None` for
    /// records produced by the common-byte-repetition check, which runs
    /// before atom extraction.
    pub atom_stats: Option<AtomStats>,
    /// Sub-expressions identified as the likely cause of slowness.
    /// Best-effort: may be empty even for slow patterns. Always empty if the
    /// pattern is not slow.
    pub culprits: Vec<Culprit>,
}

/// Statistics about the atoms extracted from a pattern.
#[derive(Clone, Debug)]
pub struct AtomStats {
    /// Total number of atoms extracted from the pattern.
    pub count: usize,
    /// Length of the shortest atom. 0 when `count` is 0.
    pub min_len: usize,
    /// Length of the longest atom. 0 when `count` is 0.
    pub max_len: usize,
    /// Number of atoms that match the pattern exactly (no verification
    /// against the regexp VM needed).
    pub exact_count: usize,
    /// Up to [`MAX_SAMPLE_ATOMS`] sample atoms.
    pub samples: Vec<Vec<u8>>,
}

/// The heuristic that classified a pattern as slow.
///
/// All variants except `CommonByteRepetition` mirror the conditions checked in
/// `Compiler::c_regexp`; `CommonByteRepetition` mirrors the check for
/// repetitions of very common bytes done while processing the rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlowReason {
    /// No atoms could be extracted; the pattern must be verified at every
    /// byte of the scanned data.
    NoAtoms,
    /// A single zero-length atom was extracted. Extreme case.
    ZeroLengthAtom,
    /// The only extracted atom is shorter than 2 bytes.
    SingleShortAtom {
        /// Length of the sole extracted atom.
        len: usize,
    },
    /// Multiple atoms, the shortest is below 2 bytes.
    MinAtomTooShort {
        /// Length of the shortest atom.
        min: usize,
        /// Total number of atoms extracted.
        count: usize,
    },
    /// More than 2700 atoms, all exactly 2 bytes long.
    TooManyShortAtoms {
        /// Total number of atoms extracted.
        count: usize,
    },
    /// The pattern is a repetition of a very common byte (e.g. `00`, `90`,
    /// `FF`) and is neither anchored nor modified by xor/fullword/base64.
    CommonByteRepetition,
}

impl SlowReason {
    /// Applies the slow-pattern heuristics to a sequence of atom lengths.
    /// Returns `None` if the atoms are good enough.
    pub(crate) fn from_atom_sizes<I>(sizes: I) -> Option<SlowReason>
    where
        I: IntoIterator<Item = usize>,
    {
        let mut count = 0_usize;
        let mut min = usize::MAX;
        let mut max = 0_usize;
        for len in sizes {
            count += 1;
            min = min.min(len);
            max = max.max(len);
        }
        match count {
            // No atoms, slow pattern.
            0 => Some(SlowReason::NoAtoms),
            // Only one atom of len 0. Exceptionally extreme case.
            1 if min == 0 => Some(SlowReason::ZeroLengthAtom),
            // Only one atom shorter than 2 bytes, slow pattern.
            1 if min < 2 => Some(SlowReason::SingleShortAtom { len: min }),
            // More than one atom, at least one shorter than 2 bytes.
            _ if min < 2 => Some(SlowReason::MinAtomTooShort { min, count }),
            // More than 2700 atoms, all with exactly 2 bytes. Why 2700?
            // The larger the number of atoms the higher the odds of finding
            // one of them in the data, which slows down the scan. The regex
            // [A-Za-z]{N,} (with N>=2) produces (26+26)^2 = 2704 atoms. So,
            // 2700 is large enough, but produces a warning with the
            // aforementioned regex.
            _ if min == 2 && max == 2 && count > 2700 => {
                Some(SlowReason::TooManyShortAtoms { count })
            }
            // In all other cases the pattern is not slow.
            _ => None,
        }
    }
}

/// A sub-expression identified as a likely cause of poor atom extraction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Culprit {
    /// An unbounded repetition (`.*`, `.+`, `\w*`, ...) at the start or end
    /// of the pattern.
    UnboundedRepetitionAtEdge {
        /// `true` if the repetition is at the leading edge; `false` if trailing.
        leading: bool,
        /// Source text of the repetition sub-expression.
        expr: String,
    },
    /// A repetition of a large character class, e.g. `[A-Za-z]{2,}`. Forces
    /// every combination of class elements to become an atom.
    LargeClassRepetition {
        /// Number of elements in the character class.
        class_size: usize,
        /// Minimum repetition count.
        min_rep: u32,
        /// Source text of the repetition sub-expression.
        expr: String,
    },
    /// An alternation where the shortest branch caps the minimum atom
    /// length, e.g. `(foobar|ab)`.
    ShortAlternationBranch {
        /// Length (in bytes) of the shortest branch in the alternation.
        min_branch_len: usize,
        /// Source text of the alternation sub-expression.
        expr: String,
    },
    /// Nested unbounded repetitions, e.g. `(\w+)*`.
    NestedUnboundedRepetition {
        /// Source text of the outer repetition sub-expression.
        expr: String,
    },
    /// A literal region shorter than the desired atom size sitting next to
    /// an arbitrary gap, typical of hex patterns like `{ 00 [1-10] 01 }`.
    ShortFixedRegion {
        /// Length of the fixed literal region in bytes.
        len: usize,
    },
}

/// Collects [`PatternDiagnostics`] while rules are compiled.
///
/// The compiler owns one `Collector` and calls into it from a few places.
/// Every method is a no-op while collection is disabled, so callers don't
/// need to check. Keeping the state and the record-building logic here
/// leaves upstream's `compiler/mod.rs` with one field and a few one-line
/// calls.
///
/// Patterns are deduplicated: when a rule declares a pattern that an earlier
/// rule (or the same rule) already declared, the compiler reuses the
/// compiled pattern and doesn't compile it again. The collector gives that
/// declaration its own copies of the original records, so every rule that
/// uses a slow pattern is reported as using it.
#[derive(Default)]
pub(crate) struct Collector {
    enabled: bool,
    records: Vec<PatternDiagnostics>,
    /// For each entry in `records`, the pattern it was compiled from. `None`
    /// for copies made for a reused pattern and for common-byte-repetition
    /// records, so only original records are copied.
    record_ids: Vec<Option<PatternId>>,
    /// Namespace and name of the rule whose patterns are being declared.
    current_rule: (String, String),
    /// Patterns declared by the rule being compiled, in order.
    declared: Vec<Declared>,
    /// Pattern being compiled, as an index into `declared`.
    current_pattern: Option<usize>,
}

/// A pattern declared by the rule being compiled.
struct Declared {
    pattern_id: PatternId,
    ident: String,
    span: Span,
    /// Whether this declaration was compiled in this rule. If not, it
    /// reuses a pattern compiled earlier.
    compiled: bool,
}

impl Collector {
    pub fn set_enabled(&mut self, yes: bool) {
        self.enabled = yes;
    }

    pub fn records(&self) -> &[PatternDiagnostics] {
        &self.records
    }

    /// Returns a position to pass to [`Collector::rollback`].
    pub fn checkpoint(&self) -> usize {
        self.records.len()
    }

    /// Discards the records added after `checkpoint`, and the state of the
    /// rule being compiled, when the compiler rolls back a rule that failed
    /// to compile.
    pub fn rollback(&mut self, checkpoint: usize) {
        self.records.truncate(checkpoint);
        self.record_ids.truncate(checkpoint);
        self.declared.clear();
        self.current_pattern = None;
    }

    /// Notes that rule `rule_name` in `namespace` declares `pattern_ident`,
    /// which got `pattern_id`. Called for every pattern of the rule, whether
    /// the pattern is new or reuses an earlier one.
    pub fn declare_pattern(
        &mut self,
        namespace: Option<&str>,
        rule_name: &str,
        pattern_id: PatternId,
        pattern_ident: &str,
        span: &Span,
    ) {
        if !self.enabled {
            return;
        }
        if self.declared.is_empty() {
            self.current_rule = (
                namespace.unwrap_or_default().to_string(),
                rule_name.to_string(),
            );
        }
        self.declared.push(Declared {
            pattern_id,
            ident: pattern_ident.to_string(),
            span: span.clone(),
            compiled: false,
        });
    }

    /// Marks the start of the compilation of the declared pattern
    /// `pattern_ident` with `pattern_id`. Records produced by
    /// [`Collector::record_regexp`] are attributed to it.
    pub fn begin_pattern(
        &mut self,
        pattern_id: PatternId,
        pattern_ident: &str,
    ) {
        if !self.enabled {
            return;
        }
        self.current_pattern = self.declared.iter().position(|d| {
            d.pattern_id == pattern_id && d.ident == pattern_ident
        });
        if let Some(idx) = self.current_pattern {
            self.declared[idx].compiled = true;
        }
    }

    /// Marks the end of the compilation of a rule's patterns. Every declared
    /// pattern that reused an earlier one gets copies of that pattern's
    /// records, attributed to this rule and declaration.
    pub fn end_patterns(&mut self, report_builder: &ReportBuilder) {
        self.current_pattern = None;
        if !self.enabled || self.declared.iter().all(|d| d.compiled) {
            self.declared.clear();
            return;
        }

        let origin = report_builder.get_current_origin();
        let (namespace, rule_name) = &self.current_rule;
        let mut copies = Vec::new();

        for declared in self.declared.iter().filter(|d| !d.compiled) {
            for (record, id) in self.records.iter().zip(&self.record_ids) {
                if *id == Some(declared.pattern_id) {
                    let mut copy = record.clone();
                    copy.namespace.clone_from(namespace);
                    copy.rule_name.clone_from(rule_name);
                    copy.pattern_ident.clone_from(&declared.ident);
                    copy.span = declared.span.clone();
                    copy.origin.clone_from(&origin);
                    copies.push(copy);
                }
            }
        }

        self.record_ids.extend(copies.iter().map(|_| None));
        self.records.extend(copies);
        self.declared.clear();
    }

    /// Records a pattern flagged by the common-byte-repetition check, which
    /// runs before atom extraction. This check runs for every pattern of
    /// every rule, reused or not.
    pub fn record_common_byte_repetition(
        &mut self,
        namespace: Option<&str>,
        rule_name: &str,
        pattern_ident: &str,
        span: &Span,
        report_builder: &ReportBuilder,
    ) {
        if !self.enabled {
            return;
        }
        self.record_ids.push(None);
        self.records.push(PatternDiagnostics {
            namespace: namespace.unwrap_or_default().to_string(),
            rule_name: rule_name.to_string(),
            pattern_ident: pattern_ident.to_string(),
            span: span.clone(),
            origin: report_builder.get_current_origin(),
            slow_reason: Some(SlowReason::CommonByteRepetition),
            atom_stats: None,
            culprits: Vec::new(),
        });
    }

    /// Records the regexp or hex pattern segment that is being compiled,
    /// with the atoms extracted from it.
    ///
    /// `slow_pattern` is the verdict of upstream's own slow-pattern check in
    /// `Compiler::c_regexp`. [`SlowReason::from_atom_sizes`] mirrors that
    /// check to explain the verdict; in debug builds (and so in every test
    /// run) a disagreement panics, which flags an upstream change to the
    /// thresholds that this module must follow.
    pub fn record_regexp(
        &mut self,
        hir: &Hir,
        re_atoms: &[RegexpAtom],
        slow_pattern: bool,
        span: &Span,
        report_builder: &ReportBuilder,
    ) {
        let atom_sizes = || re_atoms.iter().map(|re_atom| re_atom.atom.len());

        debug_assert_eq!(
            SlowReason::from_atom_sizes(atom_sizes()).is_some(),
            slow_pattern,
            "SlowReason::from_atom_sizes disagrees with the slow-pattern \
             check in Compiler::c_regexp; update it to match"
        );

        if !self.enabled {
            return;
        }

        let slow_reason = SlowReason::from_atom_sizes(atom_sizes());

        let Some(current) = self.current_pattern.map(|i| &self.declared[i])
        else {
            debug_assert!(false, "record_regexp called outside a pattern");
            return;
        };
        let pattern_id = current.pattern_id;
        let pattern_ident = current.ident.clone();
        let (namespace, rule_name) = self.current_rule.clone();

        let mut min_len = usize::MAX;
        let mut max_len = 0_usize;
        let mut exact_count = 0_usize;
        let mut samples = Vec::new();
        for re_atom in re_atoms {
            min_len = min_len.min(re_atom.atom.len());
            max_len = max_len.max(re_atom.atom.len());
            if re_atom.atom.is_exact() {
                exact_count += 1;
            }
            if samples.len() < MAX_SAMPLE_ATOMS {
                samples.push(re_atom.atom.as_ref().to_vec());
            }
        }

        let culprits = if slow_reason.is_some() {
            hir_analysis::find_culprits(hir.borrow())
        } else {
            Vec::new()
        };

        self.record_ids.push(Some(pattern_id));
        self.records.push(PatternDiagnostics {
            namespace,
            rule_name,
            pattern_ident,
            span: span.clone(),
            origin: report_builder.get_current_origin(),
            slow_reason,
            atom_stats: Some(AtomStats {
                count: re_atoms.len(),
                min_len: if re_atoms.is_empty() { 0 } else { min_len },
                max_len,
                exact_count,
                samples,
            }),
            culprits,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::Culprit;
    use super::PatternDiagnostics;
    use super::SlowReason;
    use crate::Compiler;
    use crate::SourceCode;

    fn diagnostics_for(src: &str) -> Vec<PatternDiagnostics> {
        let mut compiler = Compiler::new();
        compiler.collect_pattern_diagnostics(true);
        compiler.add_source(src).unwrap();
        compiler.pattern_diagnostics().to_vec()
    }

    #[test]
    fn records_slow_regexp() {
        let diags = diagnostics_for(
            r#"rule test { strings: $a = /[A-Za-z]{2,}/ condition: $a }"#,
        );
        assert_eq!(diags.len(), 1);
        let d = &diags[0];
        assert_eq!(d.rule_name, "test");
        assert_eq!(d.pattern_ident, "$a");
        assert_eq!(
            d.slow_reason,
            Some(SlowReason::TooManyShortAtoms { count: 2704 })
        );
        let stats = d.atom_stats.as_ref().unwrap();
        assert_eq!(stats.count, 2704);
        assert_eq!(stats.min_len, 2);
        assert_eq!(stats.max_len, 2);
        assert_eq!(stats.samples.len(), super::MAX_SAMPLE_ATOMS);
        assert!(d.culprits.iter().any(|c| matches!(
            c,
            Culprit::LargeClassRepetition { class_size: 52, .. }
        )));
    }

    #[test]
    fn records_origin() {
        let mut compiler = Compiler::new();
        compiler.collect_pattern_diagnostics(true);
        compiler
            .add_source(
                SourceCode::from(
                    r#"rule test { strings: $a = /[A-Za-z]{2,}/ condition: $a }"#,
                )
                .with_origin("top.yar"),
            )
            .unwrap();
        assert_eq!(compiler.pattern_diagnostics().len(), 1);
        assert_eq!(
            compiler.pattern_diagnostics()[0].origin.as_deref(),
            Some("top.yar")
        );

        // Without an origin the field is `None`.
        assert_eq!(
            diagnostics_for(
                "rule t { strings: $a = /[A-Za-z]{2,}/ condition: $a }"
            )[0]
            .origin,
            None
        );
    }

    #[test]
    fn records_origin_of_included_file() {
        let mut compiler = Compiler::new();
        compiler.collect_pattern_diagnostics(true);
        compiler
            .add_include_dir("src/compiler/tests/testdata/includes")
            .add_source(
                SourceCode::from(r#"include "included_slow.yar""#)
                    .with_origin("top.yar"),
            )
            .unwrap();
        let diags = compiler.pattern_diagnostics();
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].rule_name, "included_slow");
        // The origin refers to the included file, not to the top-level one.
        let origin = diags[0].origin.as_deref().unwrap();
        assert!(
            origin.ends_with("includes/included_slow.yar"),
            "unexpected origin: {origin}"
        );
    }

    #[test]
    fn records_healthy_regexp() {
        let diags = diagnostics_for(
            r#"rule test { strings: $a = /abcdefgh.*/ condition: $a }"#,
        );
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].slow_reason, None);
        assert!(diags[0].atom_stats.as_ref().unwrap().min_len >= 2);
        // The trailing `.*` would be a culprit if the pattern were slow.
        assert!(diags[0].culprits.is_empty());
    }

    #[test]
    fn records_common_byte_repetition() {
        let diags = diagnostics_for(
            r#"rule test { strings: $a = { 00 00 00 00 } condition: $a }"#,
        );
        // One record from the common-byte-repetition check, plus one from
        // the regular compilation of the (hex) pattern.
        let cbr: Vec<_> = diags
            .iter()
            .filter(|d| {
                d.slow_reason == Some(SlowReason::CommonByteRepetition)
            })
            .collect();
        assert_eq!(cbr.len(), 1);
        assert_eq!(cbr[0].rule_name, "test");
        assert_eq!(cbr[0].pattern_ident, "$a");
        assert!(cbr[0].atom_stats.is_none());
    }

    #[test]
    fn collection_disabled_by_default() {
        let mut compiler = Compiler::new();
        compiler
            .add_source(
                r#"rule test { strings: $a = /[A-Za-z]{2,}/ condition: $a }"#,
            )
            .unwrap();
        assert!(compiler.pattern_diagnostics().is_empty());
    }

    #[test]
    fn shared_pattern_recorded_for_every_rule() {
        let diags = diagnostics_for(
            r#"
            rule first { strings: $a = /[A-Za-z]{2,}/ condition: $a }
            rule second { strings: $x = /[A-Za-z]{2,}/ condition: $x }
            "#,
        );
        // The pattern is compiled once, but each rule gets a record.
        let users: Vec<_> = diags
            .iter()
            .map(|d| (d.rule_name.as_str(), d.pattern_ident.as_str()))
            .collect();
        assert_eq!(users, [("first", "$a"), ("second", "$x")]);
        assert_eq!(diags[0].slow_reason, diags[1].slow_reason);
        assert!(diags[1].slow_reason.is_some());
        // The copy points at the second rule's own declaration.
        assert!(diags[1].span.start() > diags[0].span.start());
    }

    #[test]
    fn same_pattern_twice_in_one_rule() {
        let diags = diagnostics_for(
            r#"rule t {
                 strings:
                   $a = /[A-Za-z]{2,}/
                   $b = /[A-Za-z]{2,}/
                 condition: $a and $b
               }"#,
        );
        let idents: Vec<_> =
            diags.iter().map(|d| d.pattern_ident.as_str()).collect();
        assert_eq!(idents, ["$a", "$b"]);
    }

    #[test]
    fn records_namespace() {
        let mut compiler = Compiler::new();
        compiler.collect_pattern_diagnostics(true);
        compiler
            .add_source(
                r#"rule t { strings: $a = /[A-Za-z]{2,}/ condition: $a }"#,
            )
            .unwrap();
        compiler.new_namespace("other");
        compiler
            .add_source(
                r#"rule t { strings: $a = /[A-Za-z]{2,}/ condition: $a }"#,
            )
            .unwrap();
        let keys: Vec<_> = compiler
            .pattern_diagnostics()
            .iter()
            .map(|d| (d.namespace.as_str(), d.rule_name.as_str()))
            .collect();
        assert_eq!(keys, [("default", "t"), ("other", "t")]);
    }

    #[test]
    fn rolled_back_rule_leaves_no_records() {
        let mut compiler = Compiler::new();
        compiler.collect_pattern_diagnostics(true);
        compiler.error_on_slow_pattern(true);
        compiler
            .add_source(
                r#"rule ok { strings: $a = /abcd[0-9]efgh/ condition: $a }"#,
            )
            .unwrap();
        // `bad` reuses `ok`'s pattern, then fails while compiling its own
        // slow `$b`, after both were declared. It is rolled back, so neither
        // its record for `$b` nor a copy for `$a` may survive.
        assert!(
            compiler
                .add_source(
                    r#"rule bad {
                         strings: $a = /abcd[0-9]efgh/ $b = /[A-Za-z]{2,}/
                         condition: $a and $b
                       }"#
                )
                .is_err()
        );
        // A later rule that reuses the pattern gets its own copy, attributed
        // to it rather than to the rolled-back rule.
        compiler
            .add_source(r#"rule later { strings: $x = /abcd[0-9]efgh/ condition: $x }"#)
            .unwrap();
        let keys: Vec<_> = compiler
            .pattern_diagnostics()
            .iter()
            .map(|d| (d.rule_name.as_str(), d.pattern_ident.as_str()))
            .collect();
        assert_eq!(keys, [("ok", "$a"), ("later", "$x")]);
    }

    #[test]
    fn chained_pattern_records_one_entry_per_segment() {
        let diags = diagnostics_for(
            r#"rule test { strings: $a = { 01 02 0? 04 [0-2000] 05 06 0? 08 } condition: $a }"#,
        );
        assert_eq!(diags.len(), 2);
        assert!(diags.iter().all(|d| d.pattern_ident == "$a"));
        assert!(diags.iter().all(|d| d.rule_name == "test"));
    }

    #[test]
    fn slow_reason_from_atom_sizes() {
        assert_eq!(
            SlowReason::from_atom_sizes(std::iter::empty()),
            Some(SlowReason::NoAtoms)
        );
        assert_eq!(
            SlowReason::from_atom_sizes([0]),
            Some(SlowReason::ZeroLengthAtom)
        );
        assert_eq!(
            SlowReason::from_atom_sizes([1]),
            Some(SlowReason::SingleShortAtom { len: 1 })
        );
        // A single atom of length >= 2 is fine.
        assert_eq!(SlowReason::from_atom_sizes([2]), None);
        // Multiple atoms, one shorter than 2 bytes.
        assert_eq!(
            SlowReason::from_atom_sizes([4, 1, 4]),
            Some(SlowReason::MinAtomTooShort { min: 1, count: 3 })
        );
        // A zero-length atom among others is MinAtomTooShort, not
        // ZeroLengthAtom (which requires it to be the only atom).
        assert_eq!(
            SlowReason::from_atom_sizes([0, 4]),
            Some(SlowReason::MinAtomTooShort { min: 0, count: 2 })
        );
        // 2701 atoms of exactly 2 bytes -> too many short atoms.
        assert_eq!(
            SlowReason::from_atom_sizes(std::iter::repeat_n(2, 2701)),
            Some(SlowReason::TooManyShortAtoms { count: 2701 })
        );
        // 2700 atoms of 2 bytes is still acceptable.
        assert_eq!(
            SlowReason::from_atom_sizes(std::iter::repeat_n(2, 2700)),
            None
        );
        // Mixed lengths with min >= 2 are fine regardless of count.
        assert_eq!(
            SlowReason::from_atom_sizes(std::iter::repeat_n(3, 5000)),
            None
        );
    }
}
