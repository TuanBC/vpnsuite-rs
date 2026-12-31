//! Turns speed samples into SVG path data for a 1000 x 1000 box.

use std::collections::VecDeque;
use std::fmt::Write;
use vpnsuite_protocol::Sample;

/// Enough for a curve without visible corners at this widget's width.
const MAX_POINTS: usize = 240;
/// Keeps keepalive traffic from filling the whole height.
const MIN_SCALE: f64 = 10_000.0;

pub struct Graph {
    pub download: String,
    pub upload: String,
    /// Bytes per second at the top edge.
    pub top: f64,
}

/// The next of 1, 2, 5, 10, 20, ... at or above `value`.
fn round_up(value: f64) -> f64 {
    let magnitude = 10f64.powf(value.log10().floor());
    [1.0, 2.0, 5.0, 10.0].into_iter().map(|m| m * magnitude).find(|&v| v >= value).unwrap_or(value)
}

fn visible(samples: &VecDeque<Sample>, window_ms: u64) -> (u64, Vec<&Sample>) {
    let end = samples.back().map_or(0, |s| s.unix_ms);
    let start = end.saturating_sub(window_ms);
    (start, samples.iter().filter(|s| s.unix_ms >= start).collect())
}

pub fn build(samples: &VecDeque<Sample>, window_ms: u64) -> Graph {
    let (start, points) = visible(samples, window_ms);
    // Average groups of samples when there are more than fit.
    let group = points.len().div_ceil(MAX_POINTS).max(1);
    let points: Vec<(f64, f64, f64)> = points
        .chunks(group)
        .map(|c| {
            let mean = |f: fn(&Sample) -> f64| c.iter().map(|s| f(s)).sum::<f64>() / c.len() as f64;
            let x = (c[c.len() - 1].unix_ms - start) as f64 / window_ms as f64 * 1000.0;
            (x, mean(|s| s.rx_bytes_per_sec), mean(|s| s.tx_bytes_per_sec))
        })
        .collect();
    let peak = points.iter().fold(MIN_SCALE, |m, p| m.max(p.1).max(p.2));
    let top = round_up(peak);
    let path = |value: fn(&(f64, f64, f64)) -> f64| {
        let mut out = String::new();
        for (i, p) in points.iter().enumerate() {
            let y = 1000.0 - value(p) / top * 1000.0;
            let _ = write!(out, "{} {:.1} {:.1} ", if i == 0 { "M" } else { "L" }, p.0, y.clamp(4.0, 996.0));
        }
        out
    };
    Graph { download: path(|p| p.1), upload: path(|p| p.2), top }
}

/// The sample nearest to a horizontal position between 0 and 1.
pub fn sample_at(samples: &VecDeque<Sample>, window_ms: u64, position: f64) -> Option<Sample> {
    let (start, points) = visible(samples, window_ms);
    let time = start + (position.clamp(0.0, 1.0) * window_ms as f64) as u64;
    let nearest = points.into_iter().min_by_key(|s| s.unix_ms.abs_diff(time))?;
    (nearest.unix_ms.abs_diff(time) < 2000).then_some(*nearest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn samples(n: u64) -> VecDeque<Sample> {
        (0..n)
            .map(|i| Sample { unix_ms: 1_000_000 + i * 250, rx_bytes_per_sec: 40_000.0, ..Default::default() })
            .collect()
    }

    #[test]
    fn scale_steps() {
        assert_eq!(round_up(10_000.0), 10_000.0);
        assert_eq!(round_up(10_001.0), 20_000.0);
        assert_eq!(round_up(3.1e6), 5e6);
    }

    #[test]
    fn maps_values_into_the_box() {
        let g = build(&samples(241), 60_000);
        assert_eq!(g.top, 50_000.0);
        assert!(g.download.starts_with("M ") && g.download.trim_end().ends_with("L 1000.0 200.0"), "{}", g.download);
        assert!(g.upload.contains(" 996.0")); // zero stays inside the plot
        assert!(g.download.matches('L').count() < MAX_POINTS);
        assert!(build(&VecDeque::new(), 60_000).download.is_empty());
    }

    #[test]
    fn hover_finds_the_nearest_sample() {
        let s = samples(100); // covers the last 25 of 60 seconds
        assert_eq!(sample_at(&s, 60_000, 1.0).unwrap().unix_ms, s[99].unix_ms);
        assert!(sample_at(&s, 60_000, 0.1).is_none());
    }
}
