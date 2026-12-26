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
use std::sync::Arc;
use std::time::Duration;

use rustc_hash::{FxHashMap, FxHashSet};

use crate::compiler::{PatternId, RuleInfo};
use crate::scanner::ProfilingData;
use crate::scanner::context::ScanContext;

/// How many offenders are kept per rule, and how many slowest files overall.
const TOP_K: usize = 10;

/// Per-scan attribution state owned by a `ScanContext`.
///
/// Disabled by default: until [`ScanProfile::set_enabled`] turns it on,
/// [`ScanProfile::record`] returns immediately and nothing is allocated.
/// Upstream's cumulative per-rule profiling is not affected either way.
pub(crate) struct ScanProfile {
    enabled: bool,
    /// Per-rule snapshot of `time_spent_in_rule` taken at the end of the
    /// previous scan; used to compute per-scan deltas.
    rule_baseline: Vec<u64>,
    /// Per-pattern snapshot of `time_spent_in_pattern` taken at the end of
    /// the previous scan; used to compute per-scan deltas.
    pattern_baseline: FxHashMap<PatternId, u64>,
    /// One bounded top-K min-heap per rule, allocated when attribution is
    /// first enabled. Each entry is a `(time spent on this scan, label)`
    /// pair. The inner heap does not allocate until the first insertion.
    offenders_per_rule: Vec<BoundedTopK>,
    /// Bounded top-K min-heap holding the labels of the scans with the
    /// longest wall-clock duration.
    top_files: BoundedTopK,
}

impl Default for ScanProfile {
    fn default() -> Self {
        Self {
            enabled: false,
            rule_baseline: Vec::new(),
            pattern_baseline: FxHashMap::default(),
            offenders_per_rule: Vec::new(),
            top_files: BoundedTopK::new(TOP_K),
        }
    }
}

impl ScanProfile {
    /// Turns per-scan attribution on or off.
    ///
    /// When turning it on, the baselines are set to the current cumulative
    /// counters, so time spent in earlier, unattributed scans is not charged
    /// to the next labeled scan. Turning it off keeps what was recorded.
    pub fn set_enabled(
        &mut self,
        yes: bool,
        time_spent_in_rule: &[u64],
        time_spent_in_pattern: &FxHashMap<PatternId, u64>,
    ) {
        if yes && !self.enabled {
            self.rule_baseline = time_spent_in_rule.to_vec();
            self.pattern_baseline.clone_from(time_spent_in_pattern);
            if self.offenders_per_rule.len() != time_spent_in_rule.len() {
                self.offenders_per_rule = (0..time_spent_in_rule.len())
                    .map(|_| BoundedTopK::new(TOP_K))
                    .collect();
            }
        }
        self.enabled = yes;
    }

    /// Clears what was recorded, together with upstream's counters (which
    /// the caller resets to zero). Keeps the enabled state.
    pub fn clear(&mut self) {
        self.rule_baseline.fill(0);
        self.pattern_baseline.clear();
        self.offenders_per_rule.iter_mut().for_each(BoundedTopK::clear);
        self.top_files.clear();
    }

    /// The scans where the rule at `rule_idx` spent the most time, sorted
    /// descending by time. Empty if attribution was never enabled.
    pub fn top_offenders(&self, rule_idx: usize) -> Vec<FileTime> {
        self.offenders_per_rule
            .get(rule_idx)
            .map(BoundedTopK::sorted_snapshot)
            .unwrap_or_default()
    }

    /// Up to `n` labeled scans with the longest wall-clock duration, sorted
    /// descending by time.
    pub fn slowest_files(&self, n: usize) -> Vec<FileTime> {
        let mut v = self.top_files.sorted_snapshot();
        v.truncate(n);
        v
    }

    /// Records the scan that just finished. Does nothing while attribution
    /// is disabled.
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
        label: Option<&str>,
        scan_nanos: u64,
    ) {
        if !self.enabled {
            return;
        }

        if let Some(label) = label {
            // One shared allocation per scan, however many heaps keep it.
            let label: Arc<str> = Arc::from(label);

            let mut seen = FxHashSet::default();
            for (rule_idx, rule) in rules.iter().enumerate() {
                // `saturating_sub` is defensive; current >= baseline in the
                // well-formed case.
                let cond_delta = time_spent_in_rule[rule_idx]
                    .saturating_sub(self.rule_baseline[rule_idx]);

                let pat_delta = sum_pattern_times(rule, &mut seen, |id| {
                    let current =
                        time_spent_in_pattern.get(&id).copied().unwrap_or(0);
                    let baseline =
                        self.pattern_baseline.get(&id).copied().unwrap_or(0);
                    current.saturating_sub(baseline)
                });

                let rule_total = cond_delta + pat_delta;
                if rule_total > 0 {
                    self.offenders_per_rule[rule_idx]
                        .insert(Duration::from_nanos(rule_total), &label);
                }
            }

            if scan_nanos > 0 {
                self.top_files
                    .insert(Duration::from_nanos(scan_nanos), &label);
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

/// Each compiled pattern has one counter, even when multiple declarations
/// in the same rule share it. Reuse the set across rules, clearing it so a
/// different rule can still be credited for the same pattern.
pub(super) fn sum_pattern_times(
    rule: &RuleInfo,
    seen: &mut FxHashSet<PatternId>,
    time: impl FnMut(PatternId) -> u64,
) -> u64 {
    seen.clear();
    rule.patterns
        .iter()
        .map(|p| p.pattern_id)
        .filter(|id| seen.insert(*id))
        .map(time)
        .sum()
}

impl ScanContext<'_, '_> {
    /// Returns the profiling data of every rule, in the order the rules were
    /// compiled, with no time threshold and no sorting.
    ///
    /// Unlike [`ScanContext::slowest_rules`], which drops rules under 100ms,
    /// this is meant for merging: scanners built from the same `Rules`
    /// return entries that line up by index.
    pub(crate) fn rule_times(&self) -> Vec<ProfilingData<'_>> {
        let rules = self.compiled_rules;
        let mut seen = FxHashSet::default();
        rules
            .rules()
            .iter()
            .zip(self.time_spent_in_rule.iter())
            .enumerate()
            .map(|(rule_idx, (rule, condition_exec_time))| {
                let pattern_matching_time =
                    sum_pattern_times(rule, &mut seen, |id| {
                        self.time_spent_in_pattern
                            .get(&id)
                            .copied()
                            .unwrap_or(0)
                    });
                ProfilingData {
                    namespace: rules
                        .ident_pool()
                        .get(rule.namespace_ident_id)
                        .unwrap(),
                    rule: rules.ident_pool().get(rule.ident_id).unwrap(),
                    condition_exec_time: Duration::from_nanos(
                        *condition_exec_time,
                    ),
                    pattern_matching_time: Duration::from_nanos(
                        pattern_matching_time,
                    ),
                    top_offenders: self.profile.top_offenders(rule_idx),
                }
            })
            .collect()
    }
}

/// A bounded top-K min-heap of `(Duration, label)` pairs, sorted descending
/// by `Duration` when drained.
///
/// Labels are shared `Arc<str>`s: a scan that lands in many rules' heaps
/// stores one string, not one copy per rule. Insertions past the capacity
/// evict the smallest entry. Empty heaps do not allocate (matches the
/// underlying `BinaryHeap` behavior).
pub(crate) struct BoundedTopK {
    capacity: usize,
    heap: BinaryHeap<Reverse<(Duration, Arc<str>)>>,
}

impl BoundedTopK {
    pub fn new(capacity: usize) -> Self {
        Self { capacity, heap: BinaryHeap::new() }
    }

    /// Inserts `(time, label)`. If the heap is at capacity, evicts the
    /// smallest entry when `time` is greater. The label is only cloned (a
    /// reference count increment) when it is actually stored.
    pub fn insert(&mut self, time: Duration, label: &Arc<str>) {
        if self.heap.len() < self.capacity {
            self.heap.push(Reverse((time, label.clone())));
        } else if let Some(Reverse((min_time, _))) = self.heap.peek()
            && time > *min_time
        {
            self.heap.pop();
            self.heap.push(Reverse((time, label.clone())));
        }
    }

    /// Removes every entry. Keeps the allocated capacity.
    pub fn clear(&mut self) {
        self.heap.clear();
    }

    /// Returns a sorted snapshot of the heap contents, descending by `time`.
    /// Does not modify the heap.
    pub fn sorted_snapshot(&self) -> Vec<FileTime> {
        let mut v: Vec<FileTime> = self
            .heap
            .iter()
            .map(|Reverse((time, label))| FileTime {
                label: label.to_string(),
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

    fn insert(h: &mut BoundedTopK, time: Duration, label: &str) {
        h.insert(time, &Arc::from(label));
    }

    #[test]
    fn fewer_than_k_returns_all_sorted() {
        let mut h = BoundedTopK::new(5);
        insert(&mut h, d(100), "a");
        insert(&mut h, d(300), "b");
        insert(&mut h, d(200), "c");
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
            insert(&mut h, d(ms), label);
        }
        let v = h.sorted_snapshot();
        assert_eq!(v.len(), 3);
        let labels: Vec<&str> = v.iter().map(|f| f.label.as_str()).collect();
        assert_eq!(labels, vec!["c", "e", "d"]);
    }

    #[test]
    fn equal_smallest_does_not_evict() {
        let mut h = BoundedTopK::new(2);
        insert(&mut h, d(100), "a");
        insert(&mut h, d(100), "b");
        insert(&mut h, d(100), "c"); // should NOT evict (strictly greater required)
        let v = h.sorted_snapshot();
        let labels: Vec<&str> = v.iter().map(|f| f.label.as_str()).collect();
        assert_eq!(labels.len(), 2);
        assert!(!labels.contains(&"c"));
    }
}
