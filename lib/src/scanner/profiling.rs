//! Per-scan profiling attribution.
//!
//! Upstream's profiler accumulates time per rule and per pattern across all
//! scans. This module keeps the fork's extra state, [`ScanProfile`], which
//! turns those cumulative counters into per-scan deltas and remembers which
//! labeled inputs were the most expensive, per rule and overall. It lives
//! here instead of in `ScanContext` so upstream's scanner files carry a
//! single field and a few call sites.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::time::Duration;

use rustc_hash::FxHashMap;

use crate::compiler::{PatternId, RuleInfo};

/// How many offenders are kept per rule, and how many slowest files overall.
const TOP_K: usize = 10;

/// Per-scan attribution state owned by a `ScanContext`.
pub(crate) struct ScanProfile {
    /// Per-rule snapshot of `time_spent_in_rule` taken at the end of the
    /// previous scan; used to compute per-scan deltas.
    rule_baseline: Vec<u64>,
    /// Per-pattern snapshot of `time_spent_in_pattern` taken at the end of
    /// the previous scan; used to compute per-scan deltas.
    pattern_baseline: FxHashMap<PatternId, u64>,
    /// One bounded top-K min-heap per rule. Each entry is a
    /// `(time spent on this scan, label)` pair. The inner heap does not
    /// allocate until the first insertion.
    offenders_per_rule: Vec<BoundedTopK>,
    /// Bounded top-K min-heap holding the labels of the scans with the
    /// longest wall-clock duration.
    top_files: BoundedTopK,
}

impl ScanProfile {
    pub fn new(num_rules: usize) -> Self {
        Self {
            rule_baseline: vec![0; num_rules],
            pattern_baseline: FxHashMap::default(),
            offenders_per_rule: (0..num_rules)
                .map(|_| BoundedTopK::new(TOP_K))
                .collect(),
            top_files: BoundedTopK::new(TOP_K),
        }
    }

    /// The scans where the rule at `rule_idx` spent the most time, sorted
    /// descending by time.
    pub fn top_offenders(&self, rule_idx: usize) -> Vec<FileTime> {
        self.offenders_per_rule[rule_idx].sorted_snapshot()
    }

    /// Up to `n` labeled scans with the longest wall-clock duration, sorted
    /// descending by time.
    pub fn slowest_files(&self, n: usize) -> Vec<FileTime> {
        let mut v = self.top_files.sorted_snapshot();
        v.truncate(n);
        v
    }

    /// Records the scan that just finished.
    ///
    /// `time_spent_in_rule` and `time_spent_in_pattern` are upstream's
    /// cumulative counters. The difference against the baselines is this
    /// scan's share, and it is charged to `label`. Without a label nothing
    /// is recorded, but the baselines still advance so the next labeled scan
    /// gets only its own delta.
    ///
    /// `scan_nanos` is the wall-clock duration of the whole scan, which is
    /// what the slowest-files heap records. It is deliberately not the sum
    /// of per-rule times: patterns shared by several rules would be counted
    /// more than once, and pattern search and module parsing time would be
    /// missing.
    pub fn record(
        &mut self,
        rules: &[RuleInfo],
        time_spent_in_rule: &[u64],
        time_spent_in_pattern: &FxHashMap<PatternId, u64>,
        label: Option<String>,
        scan_nanos: u64,
    ) {
        if let Some(label) = label {
            for (rule_idx, rule) in rules.iter().enumerate() {
                // `saturating_sub` is defensive; current >= baseline in the
                // well-formed case.
                let cond_delta = time_spent_in_rule[rule_idx]
                    .saturating_sub(self.rule_baseline[rule_idx]);

                let mut pat_delta: u64 = 0;
                for p in rule.patterns.iter() {
                    let current = time_spent_in_pattern
                        .get(&p.pattern_id)
                        .copied()
                        .unwrap_or(0);
                    let baseline = self
                        .pattern_baseline
                        .get(&p.pattern_id)
                        .copied()
                        .unwrap_or(0);
                    pat_delta += current.saturating_sub(baseline);
                }

                let rule_total = cond_delta + pat_delta;
                if rule_total > 0 {
                    self.offenders_per_rule[rule_idx].insert(
                        Duration::from_nanos(rule_total),
                        label.clone(),
                    );
                }
            }

            if scan_nanos > 0 {
                self.top_files.insert(Duration::from_nanos(scan_nanos), label);
            }
        }

        // Advance baselines to match the current counter values.
        self.rule_baseline.copy_from_slice(time_spent_in_rule);
        for (pid, t) in time_spent_in_pattern.iter() {
            self.pattern_baseline.insert(*pid, *t);
        }
    }
}

/// A single (label, time) pair used in offender lists.
///
/// `label` is the value supplied by the caller — for file scans it is the
/// path as a string; for memory scans it is whatever was passed to
/// [`crate::ScanOptions::label`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileTime {
    /// Label identifying the scanned input.
    pub label: String,
    /// Time spent on this single scan.
    pub time: Duration,
}

/// A bounded top-K min-heap of `(Duration, String)` pairs, sorted descending
/// by `Duration` when drained.
///
/// Insertions past the capacity evict the smallest entry. Empty heaps do not
/// allocate (matches the underlying `BinaryHeap` behavior).
pub(crate) struct BoundedTopK {
    capacity: usize,
    heap: BinaryHeap<Reverse<(Duration, String)>>,
}

impl BoundedTopK {
    pub fn new(capacity: usize) -> Self {
        Self { capacity, heap: BinaryHeap::new() }
    }

    /// Inserts `(time, label)`. If the heap is at capacity, evicts the
    /// smallest entry when `time` is greater.
    pub fn insert(&mut self, time: Duration, label: String) {
        if self.heap.len() < self.capacity {
            self.heap.push(Reverse((time, label)));
        } else if let Some(Reverse((min_time, _))) = self.heap.peek()
            && time > *min_time
        {
            self.heap.pop();
            self.heap.push(Reverse((time, label)));
        }
    }

    /// Returns a sorted snapshot of the heap contents, descending by `time`.
    /// Does not modify the heap.
    pub fn sorted_snapshot(&self) -> Vec<FileTime> {
        let mut v: Vec<FileTime> = self
            .heap
            .iter()
            .map(|Reverse((time, label))| FileTime {
                label: label.clone(),
                time: *time,
            })
            .collect();
        v.sort_by_key(|f| std::cmp::Reverse(f.time));
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    #[test]
    fn fewer_than_k_returns_all_sorted() {
        let mut h = BoundedTopK::new(5);
        h.insert(d(100), "a".into());
        h.insert(d(300), "b".into());
        h.insert(d(200), "c".into());
        let v = h.sorted_snapshot();
        assert_eq!(v.len(), 3);
        assert_eq!(v[0].label, "b");
        assert_eq!(v[1].label, "c");
        assert_eq!(v[2].label, "a");
    }

    #[test]
    fn more_than_k_keeps_largest_k() {
        let mut h = BoundedTopK::new(3);
        for (label, ms) in
            [("a", 100), ("b", 50), ("c", 400), ("d", 200), ("e", 300)]
        {
            h.insert(d(ms), label.into());
        }
        let v = h.sorted_snapshot();
        assert_eq!(v.len(), 3);
        let labels: Vec<&str> = v.iter().map(|f| f.label.as_str()).collect();
        assert_eq!(labels, vec!["c", "e", "d"]);
    }

    #[test]
    fn equal_smallest_does_not_evict() {
        let mut h = BoundedTopK::new(2);
        h.insert(d(100), "a".into());
        h.insert(d(100), "b".into());
        h.insert(d(100), "c".into()); // should NOT evict (strictly greater required)
        let v = h.sorted_snapshot();
        let labels: Vec<&str> = v.iter().map(|f| f.label.as_str()).collect();
        assert_eq!(labels.len(), 2);
        assert!(labels.contains(&"a") || labels.contains(&"b"));
        assert!(!labels.contains(&"c"));
    }

    #[test]
    fn snapshot_does_not_mutate() {
        let mut h = BoundedTopK::new(3);
        h.insert(d(100), "a".into());
        h.insert(d(200), "b".into());
        let first = h.sorted_snapshot();
        let second = h.sorted_snapshot();
        assert_eq!(first, second);
    }
}
