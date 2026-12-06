//! Order statistics computed from raw samples, never estimated.
//!
//! Percentiles use the nearest-rank definition (the same one `qstate-node` uses for its live
//! metrics): the `p`-th percentile of `n` sorted samples is sample number `ceil(p/100 * n)`
//! (1-based, clamped to `1..=n`). It always returns a recorded sample, so `min <= p50 <= p95 <= p99
//! <= max` holds by construction.

use serde::{Deserialize, Serialize};

/// Nearest-rank percentile of `sorted` (ascending, non-empty).
pub fn nearest_rank(sorted: &[f64], p: f64) -> f64 {
    let n = sorted.len();
    let rank = ((p / 100.0) * n as f64).ceil() as usize;
    sorted[rank.clamp(1, n) - 1]
}

/// Summary of one sample series (same unit as the samples).
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Summary {
    /// Samples.
    pub count: usize,
    /// Arithmetic mean.
    pub mean: f64,
    /// Smallest.
    pub min: f64,
    /// Median (nearest rank).
    pub p50: f64,
    /// 95th percentile (nearest rank).
    pub p95: f64,
    /// 99th percentile (nearest rank).
    pub p99: f64,
    /// Largest.
    pub max: f64,
}

impl Summary {
    /// Summarize; `None` for no samples (or a non-finite sample).
    pub fn of(samples: &[f64]) -> Option<Summary> {
        if samples.is_empty() || samples.iter().any(|x| !x.is_finite()) {
            return None;
        }
        let mut s = samples.to_vec();
        s.sort_by(|a, b| a.total_cmp(b));
        let mean = s.iter().sum::<f64>() / s.len() as f64;
        Some(Summary {
            count: s.len(),
            mean,
            min: s[0],
            p50: nearest_rank(&s, 50.0),
            p95: nearest_rank(&s, 95.0),
            p99: nearest_rank(&s, 99.0),
            max: s[s.len() - 1],
        })
    }

    /// Summary of nanosecond samples, in milliseconds.
    pub fn of_ns_as_ms(ns: &[u64]) -> Option<Summary> {
        Self::of(&ns.iter().map(|&x| x as f64 / 1e6).collect::<Vec<_>>())
    }

    /// Summary of microsecond samples, in milliseconds.
    pub fn of_us_as_ms(us: &[u64]) -> Option<Summary> {
        Self::of(&us.iter().map(|&x| x as f64 / 1e3).collect::<Vec<_>>())
    }

    /// True if `min <= p50 <= p95 <= p99 <= max` (always, for summaries built here).
    pub fn ordered(&self) -> bool {
        self.min <= self.p50 && self.p50 <= self.p95 && self.p95 <= self.p99 && self.p99 <= self.max
    }
}

/// Median of a non-empty slice (nearest rank).
pub fn median(xs: &[f64]) -> Option<f64> {
    Summary::of(xs).map(|s| s.p50)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nearest_rank_matches_the_node_definition() {
        let s: Vec<f64> = (1..=100).map(f64::from).collect();
        assert_eq!(nearest_rank(&s, 50.0), 50.0);
        assert_eq!(nearest_rank(&s, 95.0), 95.0);
        assert_eq!(nearest_rank(&s, 99.0), 99.0);
        assert_eq!(nearest_rank(&[7.0], 99.0), 7.0);
        let s = [10.0, 20.0, 30.0, 40.0];
        assert_eq!(nearest_rank(&s, 50.0), 20.0);
        assert_eq!(nearest_rank(&s, 95.0), 40.0);
    }

    #[test]
    fn summaries_are_ordered_and_exact() {
        let x = Summary::of(&[3.0, 1.0, 2.0, 10.0]).unwrap();
        assert_eq!((x.count, x.min, x.p50, x.max), (4, 1.0, 2.0, 10.0));
        assert_eq!(x.mean, 4.0);
        assert!(x.ordered());
        assert!(Summary::of(&[]).is_none());
        assert!(Summary::of(&[1.0, f64::NAN]).is_none());
        let ms = Summary::of_ns_as_ms(&[1_000_000, 3_000_000]).unwrap();
        assert_eq!((ms.min, ms.max, ms.mean), (1.0, 3.0, 2.0));
        let us = Summary::of_us_as_ms(&[1500]).unwrap();
        assert_eq!(us.p99, 1.5);
        assert_eq!(median(&[5.0, 1.0, 3.0]), Some(3.0));
    }
}
